package mobiletor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

func (s *desktopSocket) allowed(remote netip.AddrPort) bool {
	if !s.ownersCurrent() {
		return false
	}
	s.mu.Lock()
	peer, closing := s.peers[remote], s.closing
	s.mu.Unlock()
	return !closing && peer != nil && peer.live()
}

func (s *desktopSocket) leaseDeadline() time.Time {
	s.mu.Lock()
	peers := make([]*desktopSocketPeer, 0, len(s.peers))
	for _, peer := range s.peers {
		peers = append(peers, peer)
	}
	s.mu.Unlock()
	var result time.Time
	for _, peer := range peers {
		receipt, valid := peer.snapshot()
		if !valid {
			continue
		}
		until := time.UnixMilli(min(receipt.ExpiresAt, receipt.ObservedAt+DesktopSocketReadbackAge.Milliseconds()))
		if result.IsZero() || until.Before(result) {
			result = until
		}
	}
	if s.parent != nil {
		control := s.parent.leaseDeadline()
		if !control.IsZero() && (result.IsZero() || control.Before(result)) {
			result = control
		}
	}
	return result
}

func desktopSocketDeadline(user, lease time.Time) time.Time {
	if user.IsZero() || (!lease.IsZero() && lease.Before(user)) {
		return lease
	}
	return user
}

func (s *desktopSocket) updateDeadlines() {
	lease := s.leaseDeadline()
	s.mu.Lock()
	read, write := desktopSocketDeadline(s.readUntil, lease), desktopSocketDeadline(s.writeUntil, lease)
	if s.closing {
		read, write = time.Now(), time.Now()
	}
	if s.conn != nil {
		_ = s.conn.SetReadDeadline(read)
		_ = s.conn.SetWriteDeadline(write)
	}
	if s.packet != nil {
		_ = s.packet.SetReadDeadline(read)
		_ = s.packet.SetWriteDeadline(write)
	}
	children := make([]*desktopSocket, 0, len(s.children))
	for child := range s.children {
		children = append(children, child)
	}
	s.mu.Unlock()
	// A renewed control must refresh an already-blocked relay read too.
	// Release the parent lock before the child reads its parent's lease.
	for _, child := range children {
		child.updateDeadlines()
	}
}

func (s *desktopSocket) deadline(value time.Time, read, write bool) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if read {
		s.readUntil = value
	}
	if write {
		s.writeUntil = value
	}
	s.mu.Unlock()
	s.updateDeadlines()
	if !s.live() {
		return net.ErrClosed
	}
	return nil
}

// Claim one I/O lifetime with the same owner observation and socket lock
// used to find the peer. A lookup is never an authorization by itself.
// No grant or observation is cached across operations.
func (s *desktopSocket) claimIO(remote netip.AddrPort) (*desktopSocketPeer, error) {
	if !s.ownersCurrent() {
		s.stop()
		return nil, net.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return nil, net.ErrClosed
	}
	s.io.Add(1)
	if !remote.IsValid() {
		return nil, nil
	}
	return s.peers[remote], nil
}

func (s *desktopSocket) beginIO() error {
	_, err := s.claimIO(netip.AddrPort{})
	return err
}

// Streams and fixed-peer readers cannot establish grants during a read.
// Keep a new receipt check on both sides of a blocking operation.
func (s *desktopSocket) beginGrantedIO(remote netip.AddrPort) error {
	peer, err := s.claimIO(remote)
	if err != nil {
		return err
	}
	if peer == nil || !peer.live() {
		s.io.Done()
		return net.ErrClosed
	}
	return nil
}

// The normal fixed-peer send has a live grant already. If absent or
// expired, use the original serialized grant/renewal path. Unconnected
// datagrams (including a new ICE peer) always use that path.
func (p *desktopSocketPacket) beginSend(remote netip.AddrPort) error {
	s := p.socket
	peer, err := s.claimIO(remote)
	if err != nil {
		return err
	}
	if p.connected && remote == s.remote && s.ctx != nil && s.ctx.Err() == nil && peer != nil && peer.live() {
		return nil
	}
	if _, err = s.permit(s.ctx, remote); err != nil {
		s.io.Done()
		return err
	}
	if !s.allowed(remote) {
		s.io.Done()
		s.stop()
		return net.ErrClosed
	}
	return nil
}

// Closing the broker interrupts a blocked packet read via SetDeadline
// before waiting for the read to finish. Only that owned shutdown has
// closed-socket semantics. Keep user deadlines and other errors intact.
func (s *desktopSocket) packetReadError(err error) error {
	cause := err
	if op, ok := err.(*net.OpError); ok && op != nil {
		cause = op.Err
	}
	if cause != os.ErrDeadlineExceeded {
		return err
	}
	s.mu.Lock()
	stopped := s.closing && s.ctx != nil && s.ctx.Err() != nil
	s.mu.Unlock()
	if stopped {
		return net.ErrClosed
	}
	return err
}

func (s *desktopSocket) close() error { s.stop(); <-s.done; return nil }

type desktopSocketConn struct{ socket *desktopSocket }

func (c *desktopSocketConn) Read(data []byte) (int, error) {
	s := c.socket
	if err := s.beginGrantedIO(s.remote); err != nil {
		s.stop()
		return 0, err
	}
	defer s.io.Done()
	n, err := s.conn.Read(data)
	if !s.allowed(s.remote) {
		s.stop()
		return n, errors.Join(err, net.ErrClosed)
	}
	return n, err
}

func (c *desktopSocketConn) Write(data []byte) (int, error) {
	s := c.socket
	if err := s.beginGrantedIO(s.remote); err != nil {
		s.stop()
		return 0, err
	}
	defer s.io.Done()
	n, err := s.conn.Write(data)
	if !s.allowed(s.remote) {
		s.stop()
		return n, errors.Join(err, net.ErrClosed)
	}
	return n, err
}

func (c *desktopSocketConn) Close() error                  { return c.socket.close() }
func (c *desktopSocketConn) LocalAddr() net.Addr           { return net.TCPAddrFromAddrPort(c.socket.local) }
func (c *desktopSocketConn) RemoteAddr() net.Addr          { return net.TCPAddrFromAddrPort(c.socket.remote) }
func (c *desktopSocketConn) SetDeadline(t time.Time) error { return c.socket.deadline(t, true, true) }
func (c *desktopSocketConn) SetReadDeadline(t time.Time) error {
	return c.socket.deadline(t, true, false)
}
func (c *desktopSocketConn) SetWriteDeadline(t time.Time) error {
	return c.socket.deadline(t, false, true)
}

const desktopSendReuseLimit = 8

// Readiness is a resource check only. The live grant, address, context,
// write deadline and post-write checks run for every operation as usual.
// Overlap invalidates the estimate until all outstanding writes finish.
type desktopSendRoom struct {
	// Linux may submit several complete tunnel datagrams as one GSO
	// message. A device rejecting segmentation disables it on this
	// socket only. Concurrent writers share that decision.
	segment   atomic.Bool
	mu        sync.Mutex
	writers   int
	slots     int
	available func() int
}

func (q *desktopSendRoom) reserve(n, largest int) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.writers++
	if q.writers != 1 || n <= 0 || largest <= 0 || largest > 1500 {
		q.slots = 0
		return false
	}
	if q.slots < n {
		// A single native group may contain more packets than we
		// allow across independent writes. Charge its entire cost now,
		// and keep no credit from such a group for a later caller.
		q.slots = min(q.available(), max(n, desktopSendReuseLimit))
	}
	if q.slots < n {
		q.slots = 0
		return false
	}
	q.slots -= n
	return true
}
func (q *desktopSendRoom) finish() {
	q.mu.Lock()
	q.writers--
	q.mu.Unlock()
}

type desktopSocketPacket struct {
	room         *desktopSendRoom
	socket       *desktopSocket
	connected    bool
	readMu       sync.Mutex
	readBuffer   []byte
	pressure     func()
	countdown    uint8
	waitWritable func() error
	ready        desktopReadyDatagrams
}

type desktopReadyDatagrams interface {
	next(*desktopSocketPacket, []byte) (int, netip.AddrPort, error)
	erase()
}

func (p *desktopSocketPacket) ReadFrom(data []byte) (int, net.Addr, error) {
	n, remote, err := p.readFrom(data)
	if err != nil {
		return 0, nil, err
	}
	return n, net.UDPAddrFromAddrPort(remote), nil
}

// Called under readMu for each authorized datagram, including grouped reads.
func (p *desktopSocketPacket) samplePressure() {
	if p.pressure != nil && p.countdown == 0 {
		p.pressure()
		p.countdown = 63
	} else if p.countdown != 0 {
		p.countdown--
	}
}

func (p *desktopSocketPacket) readFrom(data []byte) (int, netip.AddrPort, error) {
	p.readMu.Lock()
	defer p.readMu.Unlock()
	s := p.socket
	if p.ready != nil {
		if err := s.beginGrantedIO(s.remote); err != nil {
			p.ready.erase()
			return 0, netip.AddrPort{}, err
		}
	} else if err := s.beginIO(); err != nil {
		return 0, netip.AddrPort{}, err
	}
	defer s.io.Done()
	if p.ready != nil {
		n, peer, err := p.ready.next(p, data)
		if err != errDesktopFixedUnsupported {
			return n, peer, err
		}
		p.ready.erase()
		p.ready = nil
	}
	// Never put an ungranted peer's datagram in application-owned memory.
	// Keep one full-datagram quarantine per socket, including for small callers.
	if p.readBuffer == nil {
		p.readBuffer = make([]byte, 65535)
	}
	buffer := p.readBuffer
	// Only the concrete UDP socket guarantees a known written prefix. Include
	// rejected packets in the high-water mark, even before a shorter reply.
	// On any uncertain read or opaque adapter, erase the whole quarantine.
	udp, direct := s.packet.(*net.UDPConn)
	dirty := 0
	defer func() { clear(buffer[:dirty]) }()
	for discarded := 0; discarded < DesktopSocketPeerLimit; discarded++ {
		var n int
		var remote netip.AddrPort
		var err error
		if direct {
			n, remote, err = udp.ReadFromUDPAddrPort(buffer)
			remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			dirty = max(dirty, n)
		} else {
			dirty = len(buffer)
			var address net.Addr
			n, address, err = s.packet.ReadFrom(buffer)
			if err == nil && address != nil {
				remote, _ = netip.ParseAddrPort(address.String())
			}
		}
		if n < 0 || n > len(buffer) {
			dirty = len(buffer)
			return 0, netip.AddrPort{}, errors.New("invalid desktop UDP receive length")
		}
		if err != nil {
			dirty = len(buffer)
			return 0, netip.AddrPort{}, s.packetReadError(err)
		}
		if remote.IsValid() && s.allowed(remote) && (!p.connected || remote == s.remote) {
			p.samplePressure()
			// Both socket control and the final owner observation can outlast
			// a grant. Check the exact receipt again before exposing any bytes.
			if !s.allowed(remote) {
				return 0, netip.AddrPort{}, net.ErrClosed
			}
			return copy(data, buffer[:n]), remote, nil
		}
		if !s.live() {
			return 0, netip.AddrPort{}, net.ErrClosed
		}
	}
	return 0, netip.AddrPort{}, errors.New("desktop physical socket rejected ungranted UDP peers")
}

func (p *desktopSocketPacket) WriteTo(data []byte, address net.Addr) (int, error) {
	if address == nil || address.Network() != "udp" || len(data) > 65507 {
		return 0, errors.New("desktop physical UDP requires a bounded datagram and numeric peer")
	}
	// A connected UDP socket already has a validated numeric peer. Skip
	// formatting and parsing it again only on an exact match. All other
	// destinations retain the normal validation and grant path below.
	var remote netip.AddrPort
	var err error
	if a, ok := address.(*net.UDPAddr); ok && a != nil && p.connected && a.Port > 0 && a.Port <= 65535 && a.Zone == "" && a.AddrPort() == p.socket.remote {
		remote = p.socket.remote
	} else {
		_, remote, err = desktopSocketDestination("udp", address.String())
		if err != nil || p.connected && remote != p.socket.remote {
			return 0, errors.New("desktop physical UDP peer changed")
		}
	}
	s := p.socket
	if err := p.beginSend(remote); err != nil {
		return 0, err
	}
	defer s.io.Done()
	ready := false
	if p.room != nil {
		ready = p.room.reserve(1, len(data))
		defer p.room.finish()
	}
	if p.waitWritable != nil && len(data) != 0 {
		if !ready {
			if err := p.waitWritable(); err != nil {
				return 0, err
			}
		}
		// Waiting can span a renewal or revocation. Retain the same single
		// datagram write and recheck its grant before using the socket.
		if !s.allowed(remote) {
			s.stop()
			return 0, net.ErrClosed
		}
	}
	var n int
	if udp, ok := s.packet.(*net.UDPConn); ok {
		n, err = udp.WriteToUDPAddrPort(data, remote)
	} else {
		n, err = s.packet.WriteTo(data, net.UDPAddrFromAddrPort(remote))
	}
	if !s.allowed(remote) {
		s.stop()
		return n, errors.Join(err, net.ErrClosed)
	}
	return n, err
}

func (p *desktopSocketPacket) Close() error {
	// Interrupt and join the physical read before waiting for its quarantine.
	err := p.socket.close()
	p.readMu.Lock()
	if p.ready != nil {
		p.ready.erase()
		p.ready = nil
	}
	clear(p.readBuffer)
	p.readBuffer = nil
	p.readMu.Unlock()
	return err
}

var errDesktopFixedUnsupported = errors.New("protected UDP group read unsupported")

func (p *desktopSocketPacket) LocalAddr() net.Addr           { return net.UDPAddrFromAddrPort(p.socket.local) }
func (p *desktopSocketPacket) SetDeadline(t time.Time) error { return p.socket.deadline(t, true, true) }
func (p *desktopSocketPacket) SetReadDeadline(t time.Time) error {
	return p.socket.deadline(t, true, false)
}
func (p *desktopSocketPacket) SetWriteDeadline(t time.Time) error {
	return p.socket.deadline(t, false, true)
}

type desktopConnectedPacket struct {
	packet *desktopSocketPacket
	remote *net.UDPAddr
}

func (c *desktopConnectedPacket) Read(p []byte) (int, error) {
	n, _, err := c.packet.readFrom(p)
	return n, err
}
func (c *desktopConnectedPacket) Write(p []byte) (int, error)   { return c.packet.WriteTo(p, c.remote) }
func (c *desktopConnectedPacket) Close() error                  { return c.packet.Close() }
func (c *desktopConnectedPacket) LocalAddr() net.Addr           { return c.packet.LocalAddr() }
func (c *desktopConnectedPacket) RemoteAddr() net.Addr          { return c.remote }
func (c *desktopConnectedPacket) SetDeadline(t time.Time) error { return c.packet.SetDeadline(t) }
func (c *desktopConnectedPacket) SetReadDeadline(t time.Time) error {
	return c.packet.SetReadDeadline(t)
}
func (c *desktopConnectedPacket) SetWriteDeadline(t time.Time) error {
	return c.packet.SetWriteDeadline(t)
}

// Cancel has a synchronous admission effect; Close is the separately bounded
// acknowledgment that both policy removal and all actual socket work joined.
var _ interface{ Close(context.Context) error } = (*DesktopSocketBroker)(nil)
