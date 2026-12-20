package directaes

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/transport/v5/deadline"
)

const (
	dataSlots       = 64
	clientDataSlots = 256
	// The client has one receive owner. On the shared listener, each
	// peer has a smaller allowance, mostly for short encrypted requests.
	clientBurstSlots = 1024
	// Only verified, dedicated desktop packet exits can use the extra
	// ordinary-size slots. They allocate payload storage on demand.
	packetExitBurstSlots = 2048
	burstWidth           = 1536
	serverSmallSlots     = 512
	serverSmallWidth     = 256
	serverBurstSlots     = 64
)

// DTLS 1.3 uses the low ranges of the first octet. Only the fixed RTP
// header is a candidate for the authenticated packet path.
func packetRecord(b []byte) bool {
	return len(b) >= PacketOverhead && b[0] == 0x80 && b[1] == packetType
}

type clientSocket struct {
	net.Conn
	route atomic.Pointer[dataPath]
}

// Pion remains the sole read owner. Never dial again or unwrap a protected
// connection. A packet cannot create a session or change its destination.
func (s *clientSocket) Read(b []byte) (int, error) {
	for {
		n, err := s.Conn.Read(b)
		if err != nil || !packetRecord(b[:n]) {
			return n, err
		}
		if d := s.route.Load(); d != nil {
			d.deliver(b[:n])
		}
	}
}

type packetRouter struct {
	net.PacketConn
	mu    sync.RWMutex
	peers map[netip.AddrPort]*dataPath
}

func newPacketRouter(pc net.PacketConn) *packetRouter {
	return &packetRouter{PacketConn: pc, peers: make(map[netip.AddrPort]*dataPath)}
}
func peerAddress(a net.Addr) (netip.AddrPort, bool) {
	udp, ok := a.(*net.UDPAddr)
	if !ok || udp == nil || udp.Port < 1 || udp.Port > 65535 {
		return netip.AddrPort{}, false
	}
	ap := udp.AddrPort()
	return ap, ap.IsValid()
}

func (r *packetRouter) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := r.PacketConn.ReadFrom(b)
		if err != nil || !packetRecord(b[:n]) {
			return n, addr, err
		}
		id, ok := peerAddress(addr)
		if !ok {
			continue
		}
		r.mu.RLock()
		d := r.peers[id]
		r.mu.RUnlock()
		if d != nil {
			d.deliver(b[:n])
		}
	}
}

type packetExitKey struct{}

// WithPacketExit selects the larger burst reserve for a dedicated encrypted
// packet exit. It does not change the ordinary or shared listener limits.
func WithPacketExit(ctx context.Context) context.Context {
	return context.WithValue(ctx, packetExitKey{}, true)
}

// queuePressure belongs to one authenticated desktop node. It can report a
// backlog to the local TCP receiver without exposing any packet or key.
type queuePressure struct {
	readyPackets bool
	origin       time.Time
	sustained    bool
	until        atomic.Int64
	next         atomic.Int64
}

type pressureKey struct{}

// WithQueuePressure is selected before constructing the captured graph.
func WithQueuePressure(ctx context.Context) (context.Context, func() bool) {
	q := &queuePressure{origin: time.Now()}
	return context.WithValue(ctx, pressureKey{}, q), q.take
}

// WithReadyImmediateQueuePressure lets a selected WG bind drain records
// that have already arrived. Keep the original first-sample feedback.
func WithReadyImmediateQueuePressure(ctx context.Context) (context.Context, func() bool) {
	q := &queuePressure{origin: time.Now(), readyPackets: true}
	return context.WithValue(ctx, pressureKey{}, q), q.take
}

// WithSustainedQueuePressure filters short queue spikes on protected
// AWG links. The reader never waits for a sample or delays a packet.
func WithSustainedQueuePressure(ctx context.Context) (context.Context, func() bool) {
	q := &queuePressure{origin: time.Now(), sustained: true}
	return context.WithValue(ctx, pressureKey{}, q), q.take
}

// WithReadyQueuePressure opts the captured single AWG data path into
// returning records together with sustained feedback.
func WithReadyQueuePressure(ctx context.Context) (context.Context, func() bool) {
	q := &queuePressure{origin: time.Now(), sustained: true, readyPackets: true}
	return context.WithValue(ctx, pressureKey{}, q), q.take
}

// Limit feedback to one outstanding congestion indication per interval.
// All timestamps use the same monotonic origin. No timer or socket change.
func (q *queuePressure) take() bool {
	until := q.until.Load()
	if until == 0 {
		return false
	}
	now := time.Since(q.origin).Nanoseconds()
	if now >= until {
		q.until.CompareAndSwap(until, 0)
		return false
	}
	next := q.next.Load()
	return now >= next && q.next.CompareAndSwap(next, now+int64(8*time.Millisecond))
}

type packetSlot struct {
	sampled          time.Time
	storage, payload []byte
	pool             chan *packetSlot
}
type dataPath struct {
	// Written only by the serialized application reader. Each association
	// measures its own backlog, including when a separate PQ link is idle.
	congestedSince              time.Time
	pressure                    *queuePressure
	sample                      uint8
	codec                       *PacketCodec
	peer                        netip.AddrPort
	send                        func([]byte) (int, error)
	done                        chan struct{}
	available, ready            chan *packetSlot
	reserve                     []packetSlot
	burst, small                burstPool
	readMu, writeMu             sync.Mutex
	readDeadline, writeDeadline *deadline.Deadline
	pending                     *packetSlot
	failOnce                    sync.Once
	retire                      func()
	wire                        []byte
}

func (c *packetLink) activate(ctx context.Context) error {
	// v1 is available solely to authenticated old peers with no packet offer.
	// A missing SRTP selection on v2 is always fatal.
	state, ok := c.ConnectionState()
	if !ok {
		return errors.New("missing DTLS session")
	}
	if c.legacy {
		if _, selected := c.SelectedSRTPProtectionProfile(); selected || string(state.IdentityHint) != legacyIdentity || c.client != nil || state.Role() != dtls.RoleServer {
			return errors.New("invalid legacy DTLS selection")
		}
		return nil
	}
	codec, err := NewPacketCodec(c)
	if err != nil {
		return err
	}
	// Keep the shared listener's per-peer budget. Only the client has
	// a dedicated receive owner and can absorb a longer consumer stall.
	limit, queue := dataSlots, dataSlots+serverSmallSlots+serverBurstSlots
	if c.client != nil {
		limit, queue = clientDataSlots, clientDataSlots+clientBurstSlots
		if ctx.Value(packetExitKey{}) == true {
			queue = clientDataSlots + packetExitBurstSlots
		}
	}
	d := &dataPath{
		codec: codec, done: make(chan struct{}), retire: func() { _ = c.Close() },
		available: make(chan *packetSlot, limit), ready: make(chan *packetSlot, queue),
		readDeadline: deadline.New(), writeDeadline: deadline.New(),
	}
	slots := make([]packetSlot, limit)
	for i := range dataSlots {
		d.available <- &slots[i]
	}
	if c.client != nil {
		d.reserve = slots[dataSlots:]
		d.pressure, _ = ctx.Value(pressureKey{}).(*queuePressure)
		d.wire, d.send = packetSender(c.client.Conn)
		c.data = d
		c.client.route.Store(d)
	} else {
		peer, ok := peerAddress(c.RemoteAddr())
		if !ok {
			return errors.New("packet service requires an exact UDP peer")
		}
		d.wire = make([]byte, 0, MaxDatagram+PacketOverhead)
		d.peer = peer
		addr := net.UDPAddrFromAddrPort(peer)
		d.send = func(b []byte) (int, error) { return c.router.WriteTo(b, addr) }
		c.router.mu.Lock()
		if c.router.peers[peer] != nil {
			c.router.mu.Unlock()
			return errors.New("UDP peer already active")
		}
		c.data = d
		c.router.peers[peer] = d
		c.router.mu.Unlock()
	}
	var nonce [32]byte
	if err := c.confirm(ctx, &nonce); err != nil {
		return err
	}
	// Keep control and data disjoint even when an acknowledgement is lost.
	go c.watchControl(nonce)
	return nil
}

func (c *packetLink) sendControl(nonce [32]byte) error {
	n, err := c.Conn.Write(nonce[:])
	if err == nil && n != len(nonce) {
		return io.ErrShortWrite
	}
	return err
}

// A lost confirmation may generate a new authenticated record bearing the
// same challenge. Only identical, bounded retries are permitted. A control
// message can never be delivered as a service datagram.
func (c *packetLink) watchControl(nonce [32]byte) {
	defer c.Close()
	until := time.Now().Add(8 * time.Second)
	var next [32]byte
	for retries := 0; ; retries++ {
		n, err := c.Conn.Read(next[:])
		if err != nil || n != len(next) || next != nonce || retries >= 10 {
			return
		}
		if c.client == nil && time.Now().Before(until) {
			if c.Conn.SetWriteDeadline(until) != nil || c.sendControl(nonce) != nil ||
				c.Conn.SetWriteDeadline(time.Time{}) != nil {
				return
			}
		}
	}
}

func (c *packetLink) confirm(ctx context.Context, nonce *[32]byte) error {
	limit := time.Now().Add(8 * time.Second)
	if t, ok := ctx.Deadline(); ok && t.Before(limit) {
		limit = t
	}
	if err := c.Conn.SetDeadline(limit); err != nil {
		return err
	}
	settled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = c.Conn.SetDeadline(time.Now()); close(settled) })
	defer func() {
		if !stop() {
			<-settled
		}
	}()

	if c.client != nil {
		if _, err := rand.Read(nonce[:]); err != nil {
			return err
		}
		if err := c.awaitEcho(ctx, *nonce, limit); err != nil {
			return err
		}
	} else {
		n, err := c.Conn.Read(nonce[:])
		if err != nil {
			return err
		}
		if n != len(nonce) {
			return errors.New("invalid packet confirmation")
		}
		if err = c.sendControl(*nonce); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Conn.SetDeadline(time.Time{})
}

// DTLS application records are unreliable. Retry the original challenge
// within the setup budget. Each attempt uses a fresh DTLS record number.
func (c *packetLink) awaitEcho(ctx context.Context, nonce [32]byte, limit time.Time) error {
	var reply [32]byte
	for delay := 250 * time.Millisecond; time.Now().Before(limit); delay = min(2*delay, time.Second) {
		if err := c.sendControl(nonce); err != nil {
			return err
		}
		next := time.Now().Add(delay)
		if next.After(limit) {
			next = limit
		}
		if err := c.Conn.SetReadDeadline(next); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := c.Conn.Read(reply[:])
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			continue
		}
		if err != nil {
			return err
		}
		if n != len(reply) || reply != nonce {
			return errors.New("bad packet confirmation")
		}
		return nil
	}
	return context.DeadlineExceeded
}

func (c *packetLink) detach() {
	d := c.data
	close(d.done)
	if c.client != nil {
		c.client.route.CompareAndSwap(d, nil)
	} else {
		c.router.mu.Lock()
		if c.router.peers[d.peer] == d {
			delete(c.router.peers, d.peer)
		}
		c.router.mu.Unlock()
	}
	d.readDeadline.Set(time.Time{})
	d.writeDeadline.Set(time.Time{})
}

// Only the socket reader borrows slots. The initial inventory still
// handles all jumbo frames. Extra storage is allocated per pressured peer,
// never while idle. Exhaustion cannot block other sessions or DTLS.
type burstPool struct {
	free      chan *packetSlot
	allocated int
}

func (q *burstPool) take(limit, width int) *packetSlot {
	if q.free == nil {
		q.free = make(chan *packetSlot, limit)
	}
	select {
	case s := <-q.free:
		return s
	default:
		if q.allocated == limit {
			return nil
		}
		q.allocated++
		return &packetSlot{storage: make([]byte, 0, width), pool: q.free}
	}
}

func (d *dataPath) burstSlot(size int) *packetSlot {
	if size > burstWidth {
		return nil
	}
	if cap(d.available) == clientDataSlots {
		return d.burst.take(cap(d.ready)-clientDataSlots, burstWidth)
	}
	if size <= serverSmallWidth {
		if s := d.small.take(serverSmallSlots, serverSmallWidth); s != nil {
			return s
		}
	}
	return d.burst.take(serverBurstSlots, burstWidth)
}

// The capacity of ready covers all three inventories. Every published
// slot has an empty position in its own recycle queue until returned.
func (d *dataPath) recycle(s *packetSlot) {
	s.payload = nil
	if s.pool != nil {
		s.pool <- s
	} else {
		d.available <- s
	}
}

// A single receive owner transfers checked packets into reusable slots.
// Saturation drops a datagram without blocking other peers or the DTLS reader.
func (d *dataPath) deliver(wire []byte) {
	if len(wire) < PacketOverhead || len(wire) > MaxDatagram+PacketOverhead || binary.BigEndian.Uint32(wire[8:12]) != d.codec.state.rx.ssrc {
		return
	}
	select {
	case <-d.done:
		return
	default:
	}
	var slot *packetSlot
	select {
	case slot = <-d.available:
	default:
		// Only this receive owner consumes the reserve. Once used, each
		// initial slot joins the normal recycle queue. After the reserve
		// runs out, ordinary packets can borrow a bounded burst slot.
		if len(d.reserve) == 0 {
			slot = d.burstSlot(len(wire))
			if slot == nil {
				return
			}
		} else {
			slot = &d.reserve[0]
			d.reserve = d.reserve[1:]
		}
	}
	if cap(slot.storage) < len(wire) {
		width := burstWidth
		if len(wire) > width {
			width = MaxDatagram + PacketOverhead
			if cap(d.available) == clientDataSlots {
				// Grow a client jumbo slot only to its observed wire size.
				width = len(wire)
			}
		}
		slot.storage = make([]byte, 0, width)
	}
	p, err := d.codec.Open(slot.storage, wire)
	if err != nil {
		d.recycle(slot)
		if errors.Is(err, ErrKeyExpired) {
			d.failOnce.Do(func() { go d.retire() })
		}
		return
	}
	slot.payload = p
	// Sample authenticated records only. A temporary scheduler pause with
	// no queue behind it must not signal congestion.
	if d.pressure != nil {
		d.sample++
		if d.sample&31 == 0 {
			slot.sampled = time.Now()
		}
	}
	d.ready <- slot
}

func (d *dataPath) read(dst []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()
	return d.readLocked(dst, true)
}

// The first read may block. A short destination leaves pending intact for
// the next call. The ordinary read and ready suffix use the same admission,
// close, expiry, congestion feedback and recycling path.
func (d *dataPath) readLocked(dst []byte, block bool) (int, error) {
	// Take a ready packet without entering the blocking three-way select.
	// Keep it pending through the same close, deadline and size checks.
	if d.pending == nil {
		select {
		case d.pending = <-d.ready:
		default:
		}
	}
	if d.pending == nil {
		if !block {
			return 0, errNoReadyRecord
		}
		select {
		case <-d.done:
			return 0, net.ErrClosed
		case <-d.readDeadline.Done():
			return 0, os.ErrDeadlineExceeded
		case d.pending = <-d.ready:
		}
	}
	select {
	case <-d.done:
		return 0, net.ErrClosed
	case <-d.readDeadline.Done():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	if len(dst) < len(d.pending.payload) {
		return 0, io.ErrShortBuffer
	}
	if q := d.pressure; q != nil && !d.pending.sampled.IsZero() {
		at := d.pending.sampled
		d.pending.sampled = time.Time{}
		if len(d.ready) >= 64 && time.Since(at) >= 2*time.Millisecond {
			if !q.sustained {
				q.until.Store((time.Since(q.origin) + 4*time.Millisecond).Nanoseconds())
			} else {
				// A scheduling pause can age every packet in an otherwise draining
				// batch. Require fresh arrivals spanning one signal lifetime. Signal
				// immediately at half capacity, leaving the other half to absorb a
				// burst while the peer responds.
				if d.congestedSince.IsZero() {
					d.congestedSince = at
				}
				if at.Sub(d.congestedSince) >= 4*time.Millisecond || len(d.ready) >= cap(d.ready)/2 {
					q.until.Store((time.Since(q.origin) + 4*time.Millisecond).Nanoseconds())
				}
			}
		} else {
			d.congestedSince = time.Time{}
			q.until.Store(0)
		}
	}
	n := copy(dst, d.pending.payload)
	d.recycle(d.pending)
	d.pending = nil
	return n, nil
}

var errNoReadyRecord = errors.New("no additional ready datagram")

// RouterVPNReadyPackets hands already authenticated records directly to
// the original bind. An embedding wrapper cannot skip its own framing.
func (c *ownedLink) RouterVPNReadyPackets(ctx context.Context, bound net.Conn, port uint16) func([][]byte, []int) (int, error) {
	link, ok := c.Conn.(*packetLink)
	if !ok || ctx == nil || bound != c || link.client == nil || link.legacy || port == 0 || link.port != port || link.data == nil || link.data.pressure == nil || !link.data.pressure.readyPackets || link.client.route.Load() != link.data {
		return nil
	}
	d := link.data
	return func(buffers [][]byte, sizes []int) (int, error) {
		if len(buffers) == 0 || len(buffers) > 4 || len(sizes) < len(buffers) {
			return 0, ErrInvalidPacket
		}
		d.readMu.Lock()
		defer d.readMu.Unlock()
		if ctx.Err() != nil || c.generation.Err() != nil || link.client.route.Load() != d {
			return 0, net.ErrClosed
		}
		// Resolve a blocked first read through either owner's cancellation too.
		if d.pending == nil {
			select {
			case d.pending = <-d.ready:
			default:
			}
		}
		if d.pending == nil {
			select {
			case <-ctx.Done():
				return 0, net.ErrClosed
			case <-c.generation.Done():
				return 0, net.ErrClosed
			case <-d.done:
				return 0, net.ErrClosed
			case <-d.readDeadline.Done():
				return 0, os.ErrDeadlineExceeded
			case d.pending = <-d.ready:
			}
		}
		count := 0
		for i, b := range buffers {
			n, err := d.readLocked(b, false)
			if err != nil {
				if i == 0 {
					return 0, err
				}
				// The engine ignores count on error. Complete the valid prefix
				// first and leave a short or expired record for the next call.
				break
			}
			sizes[i] = n
			count++
		}
		if ctx.Err() != nil || c.generation.Err() != nil || link.client.route.Load() != d {
			return 0, net.ErrClosed
		}
		return count, nil
	}
}

func (d *dataPath) write(port uint16, b []byte) (int, error) {
	if len(b) > MaxDatagram || port != 0 && len(b) > MaxDatagram-2 {
		return 0, ErrInvalidPacket
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	select {
	case <-d.done:
		return 0, net.ErrClosed
	case <-d.writeDeadline.Done():
		return 0, os.ErrDeadlineExceeded
	default:
	}
	wire, err := d.codec.seal(d.wire, b, port)
	if err != nil {
		d.failOnce.Do(func() { go d.retire() })
		return 0, err
	}
	select {
	case <-d.done:
		return 0, net.ErrClosed
	default:
	}
	n, err := d.send(wire)
	if err != nil {
		return 0, err
	}
	if n != len(wire) {
		return 0, io.ErrShortWrite
	}
	return len(b), nil
}

func (c *packetLink) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *packetLink) SetReadDeadline(t time.Time) error {
	if c.data == nil {
		return c.Conn.SetReadDeadline(t)
	}
	c.data.readDeadline.Set(t)
	return nil
}

func (c *packetLink) SetWriteDeadline(t time.Time) error {
	if c.data == nil {
		return c.Conn.SetWriteDeadline(t)
	}
	c.data.writeDeadline.Set(t)
	if c.client != nil {
		return c.client.Conn.SetWriteDeadline(t)
	}
	return nil
}
