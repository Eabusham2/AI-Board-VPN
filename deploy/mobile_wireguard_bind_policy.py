"""Retain the pinned WireGuard bind's original context and each Open/Close generation."""
from pathlib import Path
import hashlib
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
_stack_spec=importlib.util.spec_from_file_location('routervpn_wireguard_stack',ROOT/'deploy/mobile_wireguard_stack_policy.py')
STACK=importlib.util.module_from_spec(_stack_spec)
_stack_spec.loader.exec_module(STACK)
# Reuse the existing exact-module owner. Its ordinary QUIC/HY2 default stays
# separate. Both the inbound metadata and outbound vectors stay hash pinned.
_module_spec=importlib.util.spec_from_file_location('routervpn_wireguard_module_owner',ROOT/'deploy/prepare-hysteria2-deadlines.py')
MODULE_OWNER=importlib.util.module_from_spec(_module_spec)
_module_spec.loader.exec_module(MODULE_OWNER)
GRO_MODULE={
    'module': 'github.com/sagernet/wireguard-go',
    'version': 'v0.0.6',
    'sum': 'h1:zAjWSzufYThDsyLHxPLyyR+XdpBMlFDWD7WxJAvynSw=',
    'copy': 'routervpn-patched-wireguard',
    'guards': {'conn/bind_std.go': '2ec0aa7b8c4b4a5292fee45cb31084891136416e'},
    'patches': {'conn/bind_std.go': ((
        '''			msgs[n].N = copied
			msgs[n].Addr = msg.Addr
''',
        '''			msgs[n].N = copied
			msgs[n].Addr = msg.Addr
			// Each split datagram retains the original receive control data.
			// append handles an overlapping destination and grows a short OOB buffer.
			msgs[n].OOB = append(msgs[n].OOB[:0], msg.OOB[:msg.NN]...)
			msgs[n].NN = msg.NN
''',
    ),)},
    'extra': {},
}
# Existing prepared copies predate the IPv6 pool and partial-send fixes.
# The pinned SagerNet writer already uses one iovec per datagram. Keep its
# reserved-byte and egress-provider paths, and count individual datagrams
# rather than sendmmsg entries when switching out of segmentation offload.
GRO_ONLY = GRO_MODULE
BIND_PATH = 'conn/bind_std.go'
BIND_EDITS = (
    ('\t"fmt"\n\t"net"', '\t"fmt"\n\t"io"\n\t"net"'),
    ('\t\tcopy(ua.IP, as16[:])\n\t\tua.IP = ua.IP[:16]',
     '\t\tua.IP = ua.IP[:16]\n\t\tcopy(ua.IP, as16[:])'),
    ('''func (s *StdNetBind) putMessages(msgs *[]ipv6.Message) {
	for i := range *msgs {
		buffers := (*msgs)[i].Buffers
		for j := range buffers {
			buffers[j] = nil
		}''',
     '''func (s *StdNetBind) putMessages(msgs *[]ipv6.Message, used int) {
	resetWireGuardBatch((*msgs)[:used])
	s.msgsPool.Put(msgs)
}

func resetWireGuardBatch(msgs []ipv6.Message) {
	for i := range msgs {
		buffers := msgs[i].Buffers
		clear(buffers[:cap(buffers)])'''),
    ('''		(*msgs)[i] = ipv6.Message{Buffers: buffers[:1], OOB: (*msgs)[i].OOB[:0]}
	}
	s.msgsPool.Put(msgs)''',
     '''		msgs[i] = ipv6.Message{Buffers: buffers[:1], OOB: msgs[i].OOB[:0]}
	}'''),
    ('defer s.putMessages(msgs)\n\tua :=', 'defer s.putMessages(msgs, len(bufs))\n\tua :='),
    ('''	msgs := s.getMessages()
	for i := range bufs {
		(*msgs)[i].Buffers[0] = bufs[i]
		(*msgs)[i].OOB = (*msgs)[i].OOB[:cap((*msgs)[i].OOB)]
	}
	defer s.putMessages(msgs)
	var numMsgs int
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		if rxOffload {
			readAt := len(*msgs) - (IdealBatchSize / udpSegmentMaxDatagrams)
			numMsgs, err = br.ReadBatch((*msgs)[readAt:], 0)
			if err != nil {
				return 0, err
			}
			numMsgs, err = splitCoalescedMessages(*msgs, readAt, getGSOSize)
			if err != nil {
				return 0, err
			}
		} else {
			numMsgs, err = br.ReadBatch(*msgs, 0)
			if err != nil {
				return 0, err
			}
		}
	} else {
		msg := &(*msgs)[0]
		msg.N, msg.NN, _, msg.Addr, err = conn.ReadMsgUDP(msg.Buffers[0], msg.OOB)
		if err != nil {
			return 0, err
		}
		numMsgs = 1
	}
''',
     '''	limit := min(IdealBatchSize, len(bufs), len(sizes), len(eps))
	if limit == 0 {
		return 0, io.ErrShortBuffer
	}
	msgs := s.getMessages()
	batch := (*msgs)[:limit]
	readAt := 0
	multi := runtime.GOOS == "linux" || runtime.GOOS == "android"
	if multi && rxOffload {
		readAt = limit - max(1, limit/udpSegmentMaxDatagrams)
	}
	for i := readAt; i < limit; i++ {
		batch[i].Buffers[0] = bufs[i]
		batch[i].OOB = batch[i].OOB[:cap(batch[i].OOB)]
	}
	var numMsgs int
	defer func() {
		// Expanded output may overlap the tail submitted to the kernel.
		resetWireGuardBatch(batch[:min(numMsgs, readAt)])
		resetWireGuardBatch(batch[readAt:])
		s.msgsPool.Put(msgs)
	}()
	if multi {
		count, readErr := br.ReadBatch(batch[readAt:], 0)
		if readErr != nil {
			return 0, readErr
		}
		if count < 0 || count > limit-readAt {
			return 0, io.ErrUnexpectedEOF
		}
		if rxOffload {
			numMsgs, err = splitCoalescedMessages(batch[:readAt+count], readAt, getGSOSize, bufs)
			if err != nil {
				return 0, err
			}
		} else {
			numMsgs = count
		}
	} else {
		msg := &batch[0]
		msg.N, msg.NN, _, msg.Addr, err = conn.ReadMsgUDP(msg.Buffers[0], msg.OOB)
		if err != nil {
			return 0, err
		}
		numMsgs = 1
	}
'''),
    ('firstMsgAt int, getGSO getGSOFunc)', 'firstMsgAt int, getGSO getGSOFunc, bufs [][]byte)'),
    ('''		if msg.N == 0 {
			return n, err
		}''',
     '''		if msg.N == 0 {
			continue
		}
		if msg.N < 0 || msg.N > len(msg.Buffers[0]) || msg.NN < 0 || msg.NN > len(msg.OOB) {
			return n, io.ErrShortBuffer
		}'''),
    ('end = gsoSize', 'end = min(gsoSize, msg.N)'),
    ('''			copied := copy(msgs[n].Buffers[0], msg.Buffers[0][start:end])''',
     '''			if len(bufs[n]) < end-start {
				return n, io.ErrShortBuffer
			}
			msgs[n].Buffers[0] = bufs[n]
			copied := copy(msgs[n].Buffers[0], msg.Buffers[0][start:end])'''),
    ('''		err = s.send(conn, br, (*msgs)[:n])
		if err != nil && offload && errShouldDisableUDPGSO(err) {''',
     '''		accepted, sendErr := s.send(conn, br, (*msgs)[:n])
		err = sendErr
		if err != nil && (errShouldDisableUDPGSO(err) || errors.Is(err, syscall.EINVAL)) {
			bufs = bufs[accepted:]'''),
    ('\t\t\t(*msgs)[i].Buffers[0] = bufs[i][offset:]',
     '''			(*msgs)[i].Buffers = (*msgs)[i].Buffers[:1]
			(*msgs)[i].OOB = (*msgs)[i].OOB[:0]
			(*msgs)[i].Buffers[0] = bufs[i][offset:]'''),
    ('err = s.send(conn, br, (*msgs)[:len(bufs)])',
     '_, err = s.send(conn, br, (*msgs)[:len(bufs)])'),
    ('''func (s *StdNetBind) send(conn *net.UDPConn, pc batchWriter, msgs []ipv6.Message) error {
	var (
		n     int
		err   error
		start int
	)
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		for {
			n, err = pc.WriteBatch(msgs[start:], 0)
			if err != nil || n == len(msgs[start:]) {
				break
			}
			start += n
		}
	} else {
		if supportsMsgX {
			return s.sendMsgX(conn, msgs)
		}
		for _, msg := range msgs {
			_, _, err = conn.WriteMsgUDP(msg.Buffers[0], msg.OOB, msg.Addr.(*net.UDPAddr))
			if err != nil {
				break
			}
		}
	}
	return err
}''',
     '''func (s *StdNetBind) send(conn *net.UDPConn, pc batchWriter, msgs []ipv6.Message) (int, error) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		if supportsMsgX {
			return 0, s.sendMsgX(conn, msgs)
		}
		for i, msg := range msgs {
			if _, _, err := conn.WriteMsgUDP(msg.Buffers[0], msg.OOB, msg.Addr.(*net.UDPAddr)); err != nil {
				return i, err
			}
		}
		return len(msgs), nil
	}
	accepted := 0
	for len(msgs) > 0 {
		n, err := pc.WriteBatch(msgs, 0)
		if n > len(msgs) {
			return accepted, io.ErrShortWrite
		}
		if n > 0 {
			for _, msg := range msgs[:n] {
				accepted += len(msg.Buffers)
			}
			msgs = msgs[n:]
		}
		if err != nil {
			return accepted, err
		}
		if n <= 0 {
			return accepted, io.ErrNoProgress
		}
	}
	return accepted, nil
}'''),
)
GRO_MODULE = dict(GRO_ONLY, upgrade_from=(GRO_ONLY, BIND_PATH), patches={BIND_PATH: GRO_ONLY['patches'][BIND_PATH] + BIND_EDITS})

# The native paired PQ owner can wait for its original peer to finish the
# first authenticated handshake. Expose a boolean, never key material, to
# the retained protocol owner. Do not modify the handshake or its timers.
PRE_HANDSHAKE = GRO_MODULE
TIMERS = 'device/timers.go'
GRO_MODULE = MODULE_OWNER.previous_module_copy(PRE_HANDSHAKE)
GRO_MODULE['upgrade_from'] = (PRE_HANDSHAKE, TIMERS)
GRO_MODULE['guards'][TIMERS] = 'd30f26be3c9b9d1313944b3b841eb2ccf96b5b94'
GRO_MODULE['patches'][TIMERS] = ((
    '''	peer.lastHandshakeNano.Store(time.Now().UnixNano())
}''',
    '''	peer.lastHandshakeNano.Store(time.Now().UnixNano())
}

func (peer *Peer) RouterVPNFirstHandshakeReady() bool {
	return peer.lastHandshakeNano.Load() != 0
}''',
),)


SOURCE_SHA='b423558e90f6aa2f1d14258ad9ea311c455cd038'
LEGACY_OLD='''func (c *ClientBind) connect() (*wireConn, error) {
	serverConn := c.conn
	if serverConn != nil {
		select {
		case <-serverConn.done:
			serverConn = nil
		default:
			return serverConn, nil
		}
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	serverConn = c.conn'''
LEGACY_NEW='''func (c *ClientBind) connect() (*wireConn, error) {
	// Publication of the connection and its done channel shares the same lock
	// as connection replacement. The old unlocked fast path raced receive/send.
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	serverConn := c.conn'''
OLD='''package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
)

var _ conn.Bind = (*ClientBind)(nil)

type ClientBind struct {
	ctx                 context.Context
	logger              logger.Logger
	pauseManager        pause.Manager
	bindCtx             context.Context
	bindDone            context.CancelFunc
	dialer              N.Dialer
	reservedAccess      sync.RWMutex
	reservedForEndpoint map[netip.AddrPort][3]uint8
	connAccess          sync.Mutex
	conn                *wireConn
	done                chan struct{}
	isConnect           bool
	connectAddr         netip.AddrPort
	reserved            [3]uint8
}

func NewClientBind(ctx context.Context, logger logger.Logger, dialer N.Dialer, isConnect bool, connectAddr netip.AddrPort, reserved [3]uint8) *ClientBind {
	return &ClientBind{
		ctx:                 ctx,
		logger:              logger,
		pauseManager:        service.FromContext[pause.Manager](ctx),
		dialer:              dialer,
		reservedForEndpoint: make(map[netip.AddrPort][3]uint8),
		done:                make(chan struct{}),
		isConnect:           isConnect,
		connectAddr:         connectAddr,
		reserved:            reserved,
	}
}

func (c *ClientBind) connect() (*wireConn, error) {
	serverConn := c.conn
	if serverConn != nil {
		select {
		case <-serverConn.done:
			serverConn = nil
		default:
			return serverConn, nil
		}
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	serverConn = c.conn
	if serverConn != nil {
		select {
		case <-serverConn.done:
			serverConn = nil
		default:
			return serverConn, nil
		}
	}
	if c.isConnect {
		udpConn, err := c.dialer.DialContext(c.bindCtx, N.NetworkUDP, M.SocksaddrFromNetIP(c.connectAddr))
		if err != nil {
			return nil, err
		}
		c.conn = &wireConn{
			PacketConn: bufio.NewUnbindPacketConn(udpConn),
			done:       make(chan struct{}),
		}
	} else {
		udpConn, err := c.dialer.ListenPacket(c.bindCtx, M.Socksaddr{Addr: netip.IPv4Unspecified()})
		if err != nil {
			return nil, err
		}
		c.conn = &wireConn{
			PacketConn: bufio.NewPacketConn(udpConn),
			done:       make(chan struct{}),
		}
	}
	return c.conn, nil
}

func (c *ClientBind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	select {
	case <-c.done:
		c.done = make(chan struct{})
	default:
	}
	c.bindCtx, c.bindDone = context.WithCancel(c.ctx)
	return []conn.ReceiveFunc{c.receive}, 0, nil
}

func (c *ClientBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (count int, err error) {
	udpConn, err := c.connect()
	if err != nil {
		select {
		case <-c.done:
			return
		default:
		}
		c.logger.Error(E.Cause(err, "connect to server"))
		err = nil
		c.pauseManager.WaitActive()
		time.Sleep(time.Second)
		return
	}
	n, addr, err := udpConn.ReadFrom(packets[0])
	if err != nil {
		udpConn.Close()
		select {
		case <-c.done:
		default:
			c.logger.Error(E.Cause(err, "read packet"))
			err = nil
		}
		return
	}
	sizes[0] = n
	if n > 3 {
		b := packets[0]
		clear(b[1:4])
	}
	eps[0] = remoteEndpoint(M.SocksaddrFromNet(addr).Unwrap().AddrPort())
	count = 1
	return
}

func (c *ClientBind) Close() error {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	if c.bindDone != nil {
		c.bindDone()
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	common.Close(common.PtrOrNil(c.conn))
	return nil
}

func (c *ClientBind) SetMark(mark uint32) error {
	return nil
}

func (c *ClientBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	udpConn, err := c.connect()
	if err != nil {
		c.pauseManager.WaitActive()
		time.Sleep(time.Second)
		return err
	}
	destination := netip.AddrPort(ep.(remoteEndpoint))
	for _, buf := range bufs {
		if offset > 0 {
			buf = buf[offset:]
		}
		if len(buf) > 3 {
			c.reservedAccess.RLock()
			reserved, loaded := c.reservedForEndpoint[destination]
			c.reservedAccess.RUnlock()
			if !loaded {
				reserved = c.reserved
			}
			copy(buf[1:4], reserved[:])
		}
		_, err = udpConn.WriteToUDPAddrPort(buf, destination)
		if err != nil {
			udpConn.Close()
			return err
		}
	}
	return nil
}

'''
NEW='''package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
)

var _ conn.Bind = (*ClientBind)(nil)

type clientBindGeneration struct {
	ctx        context.Context
	cancel     context.CancelFunc
	connAccess sync.Mutex
	conn       *wireConn
}

type ClientBind struct {
	ctx                 context.Context
	logger              logger.Logger
	pauseManager        pause.Manager
	bindAccess          sync.Mutex
	generation          *clientBindGeneration
	dialer              N.Dialer
	reservedAccess      sync.RWMutex
	reservedForEndpoint map[netip.AddrPort][3]uint8
	isConnect           bool
	connectAddr         netip.AddrPort
	reserved            [3]uint8
}

func NewClientBind(ctx context.Context, logger logger.Logger, dialer N.Dialer, isConnect bool, connectAddr netip.AddrPort, reserved [3]uint8) *ClientBind {
	return &ClientBind{
		ctx:                 ctx,
		logger:              logger,
		pauseManager:        service.FromContext[pause.Manager](ctx),
		dialer:              dialer,
		reservedForEndpoint: make(map[netip.AddrPort][3]uint8),
		isConnect:           isConnect,
		connectAddr:         connectAddr,
		reserved:            reserved,
	}
}

func (c *ClientBind) currentGeneration() *clientBindGeneration {
	c.bindAccess.Lock()
	defer c.bindAccess.Unlock()
	return c.generation
}

func (c *ClientBind) connect() (*wireConn, error) {
	return c.connectGeneration(c.currentGeneration())
}

func (c *ClientBind) connectGeneration(g *clientBindGeneration) (*wireConn, error) {
	// A TUN-up event can expose deviceStateUp before WireGuard calls Open.
	// Never substitute a context or admit a physical dial before that Open.
	if g == nil {
		return nil, net.ErrClosed
	}
	g.connAccess.Lock()
	defer g.connAccess.Unlock()
	if err := g.ctx.Err(); err != nil {
		return nil, errors.Join(net.ErrClosed, err)
	}
	if g.conn != nil {
		select {
		case <-g.conn.done:
		default:
			return g.conn, nil
		}
	}
	var candidate net.PacketConn
	if c.isConnect {
		udpConn, err := c.dialer.DialContext(g.ctx, N.NetworkUDP, M.SocksaddrFromNetIP(c.connectAddr))
		if err != nil {
			if udpConn != nil {
				udpConn.Close()
			}
			return nil, err
		}
		candidate = bufio.NewUnbindPacketConn(udpConn)
	} else {
		udpConn, err := c.dialer.ListenPacket(g.ctx, M.Socksaddr{Addr: netip.IPv4Unspecified()})
		if err != nil {
			if udpConn != nil {
				udpConn.Close()
			}
			return nil, err
		}
		candidate = bufio.NewPacketConn(udpConn)
	}
	// Close cancels this exact generation before waiting for its dial to join.
	// A late successful dial must be retired, never published into a reopen.
	if err := g.ctx.Err(); err != nil {
		candidate.Close()
		return nil, errors.Join(net.ErrClosed, err)
	}
	g.conn = &wireConn{PacketConn: candidate, done: make(chan struct{})}
	return g.conn, nil
}

func (c *ClientBind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	c.bindAccess.Lock()
	defer c.bindAccess.Unlock()
	if c.generation != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if err := c.ctx.Err(); err != nil {
		return nil, 0, err
	}
	ctx, cancel := context.WithCancel(c.ctx)
	g := &clientBindGeneration{ctx: ctx, cancel: cancel}
	c.generation = g
	return []conn.ReceiveFunc{func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return c.receiveGeneration(g, packets, sizes, eps)
	}}, 0, nil
}

// Preserve the original pause/retry policy while allowing this bind's Close
// to join a receiver even when the shared owner remains paused and alive.
func (c *ClientBind) waitRetry(g *clientBindGeneration) error {
	if g == nil {
		return net.ErrClosed
	}
	if c.pauseManager != nil {
		wake := make(chan struct{}, 1)
		callback := c.pauseManager.RegisterCallback(func(int) {
			select {
			case wake <- struct{}{}:
			default:
			}
		})
		defer c.pauseManager.UnregisterCallback(callback)
		for c.pauseManager.IsDevicePaused() || c.pauseManager.IsNetworkPaused() {
			select {
			case <-g.ctx.Done():
				return errors.Join(net.ErrClosed, g.ctx.Err())
			case <-wake:
			}
		}
	}
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-g.ctx.Done():
		return errors.Join(net.ErrClosed, g.ctx.Err())
	case <-timer.C:
		return nil
	}
}

func (c *ClientBind) receiveGeneration(g *clientBindGeneration, packets [][]byte, sizes []int, eps []conn.Endpoint) (count int, err error) {
	udpConn, err := c.connectGeneration(g)
	if err != nil {
		if g.ctx.Err() != nil {
			return 0, errors.Join(net.ErrClosed, g.ctx.Err(), err)
		}
		c.logger.Error(E.Cause(err, "connect to server"))
		return 0, c.waitRetry(g)
	}
	n, addr, err := udpConn.ReadFrom(packets[0])
	if g.ctx.Err() != nil {
		return 0, errors.Join(net.ErrClosed, g.ctx.Err(), err)
	}
	if err != nil {
		udpConn.Close()
		c.logger.Error(E.Cause(err, "read packet"))
		return 0, nil
	}
	sizes[0] = n
	if n > 3 {
		clear(packets[0][1:4])
	}
	eps[0] = remoteEndpoint(M.SocksaddrFromNet(addr).Unwrap().AddrPort())
	return 1, nil
}

func (c *ClientBind) Close() error {
	c.bindAccess.Lock()
	defer c.bindAccess.Unlock()
	g := c.generation
	if g == nil {
		return nil
	}
	// Cancel before joining connAccess: DialContext may be blocked on this ctx.
	g.cancel()
	g.connAccess.Lock()
	defer g.connAccess.Unlock()
	common.Close(common.PtrOrNil(g.conn))
	c.generation = nil
	return nil
}

func (c *ClientBind) SetMark(mark uint32) error {
	return nil
}

func (c *ClientBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	g := c.currentGeneration()
	udpConn, err := c.connectGeneration(g)
	if err != nil {
		if g == nil {
			return err
		}
		return errors.Join(err, c.waitRetry(g))
	}
	destination := netip.AddrPort(ep.(remoteEndpoint))
	for _, buf := range bufs {
		if err := g.ctx.Err(); err != nil {
			return errors.Join(net.ErrClosed, err)
		}
		if offset > 0 {
			buf = buf[offset:]
		}
		if len(buf) > 3 {
			c.reservedAccess.RLock()
			reserved, loaded := c.reservedForEndpoint[destination]
			c.reservedAccess.RUnlock()
			if !loaded {
				reserved = c.reserved
			}
			copy(buf[1:4], reserved[:])
		}
		_, err = udpConn.WriteToUDPAddrPort(buf, destination)
		if err != nil {
			udpConn.Close()
			return err
		}
	}
	return nil
}

'''


# Existing owned copies still use the prior generation-aware scalar bind.
# Upgrade only its exact text, preserving the pristine, legacy and current pins.
PREVIOUS_NEW = NEW
NEW = NEW.replace('type clientBindGeneration struct {', '''// The pinned connected adapter always returns its captured outer peer.
// Box that immutable endpoint once per dial, even on a reconnect in the
// same generation. No read may bypass the protected ExtendedConn.
type directAESWirePacket struct {
	*bufio.UnbindPacketConn
	endpoint conn.Endpoint
}

type clientBindGeneration struct {''', 1).replace(
    '		candidate = bufio.NewUnbindPacketConn(udpConn)',
    '''		if layer, ok := udpConn.(interface{ RouterVPNDirectUDPOverhead() int }); ok && layer.RouterVPNDirectUDPOverhead() > 0 {
			// This is the outer address captured by NewUnbindPacketConn,
			// which can differ from the service inside Direct AES.
			peer := M.SocksaddrFromNet(udpConn.RemoteAddr())
			candidate = bufio.NewUnbindPacketConnWithAddr(udpConn, peer)
			if bound, ok := candidate.(*bufio.UnbindPacketConn); ok && peer.IsIP() && peer.Port != 0 {
				addr := M.SocksaddrFromNet(peer.UDPAddr()).Unwrap().AddrPort()
				candidate = &directAESWirePacket{bound, remoteEndpoint(addr)}
			}
		} else {
			candidate = bufio.NewUnbindPacketConn(udpConn)
		}''', 1).replace(
    '	n, addr, err := udpConn.ReadFrom(packets[0])',
    '''	var n int
	var addr net.Addr
	direct, fixed := udpConn.PacketConn.(*directAESWirePacket)
	if fixed {
		n, err = direct.ExtendedConn.Read(packets[0])
	} else {
		n, addr, err = udpConn.ReadFrom(packets[0])
	}''', 1).replace(
    '	eps[0] = remoteEndpoint(M.SocksaddrFromNet(addr).Unwrap().AddrPort())',
    '''	if fixed {
		eps[0] = direct.endpoint
	} else {
		eps[0] = remoteEndpoint(M.SocksaddrFromNet(addr).Unwrap().AddrPort())
	}''', 1)


# Preserve the previous generation-aware bind as an exact upgrade input.
SINGLE_PACKET_NEW = NEW
NEW = NEW.replace(
    '	"github.com/sagernet/sing/common/bufio"',
    '''	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"''', 1
).replace(
    '	"github.com/sagernet/sing/service"',
    '''	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"''', 1
).replace(
    'type clientBindGeneration struct {',
    '''// The original connected adapter owns reads, cancellation and close.
// Only a fixed authenticated UoT connection can provide this batch writer.
type readyUOTPacket struct {
	*bufio.UnbindPacketConn
	writer N.PacketBatchWriter
}

type clientBindGeneration struct {''', 1
).replace(
    '''			candidate = bufio.NewUnbindPacketConn(udpConn)
		}''',
    '''			bound := bufio.NewUnbindPacketConn(udpConn)
			candidate = bound
			if stream, ok := udpConn.(*uot.Conn); ok {
				if owner, ok := bound.(*bufio.UnbindPacketConn); ok {
					if writer, ok := bufio.CreatePacketBatchWriter(stream); ok {
						candidate = &readyUOTPacket{owner, writer}
					}
				}
			}
		}''', 1
).replace(
    '''	destination := netip.AddrPort(ep.(remoteEndpoint))
	for _, buf := range bufs {''',
    '''	destination := netip.AddrPort(ep.(remoteEndpoint))
	var writer N.PacketBatchWriter
	var frames []*buf.Buffer
	var peers []M.Socksaddr
	if ready, ok := udpConn.PacketConn.(*readyUOTPacket); ok && destination == c.connectAddr && len(bufs) > 1 && len(bufs) <= 128 {
		writer = ready.writer
		frames = make([]*buf.Buffer, 0, len(bufs))
		peers = make([]M.Socksaddr, 0, len(bufs))
	}
	for _, packet := range bufs {''', 1
)
_send, _rest = NEW.split('	for _, packet := range bufs {', 1)
_rest = _rest.replace('buf = buf[offset:]', 'packet = packet[offset:]', 1).replace(
    'len(buf) > 3', 'len(packet) > 3', 1).replace('copy(buf[1:4]', 'copy(packet[1:4]', 1)
_rest = _rest.replace(
    '		_, err = udpConn.WriteToUDPAddrPort(buf, destination)',
    '''		if writer != nil {
			// The queue owns these bytes until Send returns. No retained
			// payload, no timer and no second attempt on a partial write.
			frames = append(frames, buf.As(packet))
			peers = append(peers, M.SocksaddrFromNetIP(destination))
			continue
		}
		_, err = udpConn.WriteToUDPAddrPort(packet, destination)''', 1
).replace(
    '''	}
	return nil
}

''',
    '''	}
	if writer != nil {
		if err = g.ctx.Err(); err != nil {
			return errors.Join(net.ErrClosed, err)
		}
		if err = writer.WritePacketBatch(frames, peers); err != nil {
			udpConn.Close()
			return err
		}
	}
	return nil
}

''', 1
)
NEW = _send + '	for _, packet := range bufs {' + _rest

# The previous complete bind already had the ordered UoT writer. Keep that
# source as an upgrade input, and leave its send path byte-identical.
ORDERED_NEW = NEW
BATCH_OLD = """func (c *ClientBind) BatchSize() int {
	return 1
}"""
BATCH_NEW = """// The protected Linux launcher selects a single direct WG or WG-PQ exit.
// Reserve receive slots before Open. Only the current authenticated dial
// can populate more than one slot. The TUN reader keeps its own bound.
type routerVPNDirectReceiveKey struct{}

func RouterVPNWithDirectReceive(ctx context.Context) context.Context {
	return context.WithValue(ctx, routerVPNDirectReceiveKey{}, true)
}

func (c *ClientBind) BatchSize() int {
	if c.isConnect && c.ctx != nil && c.ctx.Value(routerVPNDirectReceiveKey{}) == true &&
		c.connectAddr.Port() != 0 && (c.connectAddr.Addr().IsPrivate() || c.connectAddr.Addr().IsLoopback()) {
		return 4
	}
	return 1
}"""
DIRECT_RECEIVE = (
    ("""	endpoint conn.Endpoint
}""", """	endpoint  conn.Endpoint
	readReady func([][]byte, []int) (int, error)
}"""),
    ("""				candidate = &directAESWirePacket{bound, remoteEndpoint(addr)}""",
     """				direct := &directAESWirePacket{UnbindPacketConn: bound, endpoint: remoteEndpoint(addr)}
				if c.BatchSize() > 1 {
					if reader, ok := udpConn.(interface {
						RouterVPNReadyPackets(context.Context, net.Conn, uint16) func([][]byte, []int) (int, error)
					}); ok {
						// Bind the inner service port to this exact dial. The outer
						// endpoint above remains the address reported to WireGuard.
						direct.readReady = reader.RouterVPNReadyPackets(g.ctx, udpConn, c.connectAddr.Port())
					}
				}
				candidate = direct"""),
    ("""	direct, fixed := udpConn.PacketConn.(*directAESWirePacket)
	if fixed {""",
     """	direct, fixed := udpConn.PacketConn.(*directAESWirePacket)
	if fixed && direct.readReady != nil {
		// The first record can block. The owner only drains an immediately
		// available suffix through the same authenticated receive path.
		if len(packets) == 0 || len(packets) > 4 || len(sizes) < len(packets) || len(eps) < len(packets) {
			return 0, errors.New("invalid WireGuard receive capacity")
		}
		count, err = direct.readReady(packets, sizes)
		if g.ctx.Err() != nil {
			return 0, errors.Join(net.ErrClosed, g.ctx.Err(), err)
		}
		if err != nil {
			udpConn.Close()
			c.logger.Error(E.Cause(err, "read packet"))
			return 0, nil
		}
		if count < 1 || count > len(packets) {
			return 0, errors.New("invalid WireGuard receive count")
		}
		for i := 0; i < count; i++ {
			if sizes[i] < 0 || sizes[i] > len(packets[i]) {
				return 0, errors.New("invalid WireGuard datagram size")
			}
			if sizes[i] > 3 {
				clear(packets[i][1:4])
			}
			eps[i] = direct.endpoint
		}
		return count, nil
	}
	if fixed {"""),
)
for _before, _after in DIRECT_RECEIVE:
    if NEW.count(_before) != 1:
        raise ValueError("Unexpected WireGuard Direct AES receive source")
    NEW = NEW.replace(_before, _after, 1)

# Keep the same captured peer as UnbindPacketConn.ReadFrom. The TCP
# address belongs to the outer stream and need not match the inner tunnel.
# Cache the normalized Endpoint only for a fixed authenticated association.
WRITE_BATCH_NEW = NEW
NEW = NEW.replace(
    '	writer N.PacketBatchWriter\n}',
    '	writer N.PacketBatchWriter\n	endpoint conn.Endpoint\n}', 1
).replace(
    '			bound := bufio.NewUnbindPacketConn(udpConn)',
    '''			peer := M.SocksaddrFromNet(udpConn.RemoteAddr())
			bound := bufio.NewUnbindPacketConnWithAddr(udpConn, peer)''', 1
).replace(
    '						candidate = &readyUOTPacket{owner, writer}',
    '''						ready := &readyUOTPacket{UnbindPacketConn: owner, writer: writer}
						if peer.IsIP() && peer.Port != 0 {
							ready.endpoint = remoteEndpoint(M.SocksaddrFromNet(peer.UDPAddr()).Unwrap().AddrPort())
						}
						candidate = ready''', 1
).replace(
    """	if fixed {
		n, err = direct.ExtendedConn.Read(packets[0])""",
    """	var stable conn.Endpoint
	if fixed {
		stable = direct.endpoint
		n, err = direct.ExtendedConn.Read(packets[0])
	} else if ready, ok := udpConn.PacketConn.(*readyUOTPacket); ok && ready.endpoint != nil {
		stable = ready.endpoint
		n, err = ready.ExtendedConn.Read(packets[0])""", 1
).replace(
    '	if fixed {\n		eps[0] = direct.endpoint',
    '	if stable != nil {\n		eps[0] = stable', 1
)

# A connected UoT socket's RemoteAddr is the outer TCP peer. Only
# the fixed, authenticated reader may bind the original inner UDP peer.
SCALAR_RECEIVE_NEW = NEW
RECORD_RECEIVE = (
	('''	writer N.PacketBatchWriter
	endpoint conn.Endpoint
}''','''	writer N.PacketBatchWriter
	endpoint conn.Endpoint
	readReady func([][]byte, []int) (int, error)
}'''),
	('''						candidate = ready
''','''						if c.BatchSize() > 1 {
							ready.readReady = stream.RouterVPNConnectedReader(g.ctx, c.connectAddr)
							if ready.readReady != nil {
								ready.endpoint = remoteEndpoint(c.connectAddr)
							}
						}
						candidate = ready
'''),
	('''	if fixed && direct.readReady != nil {
''','''	var readReady func([][]byte, []int) (int, error)
	var batchPeer conn.Endpoint
	if fixed {
		readReady, batchPeer = direct.readReady, direct.endpoint
	} else if ready, ok := udpConn.PacketConn.(*readyUOTPacket); ok {
		readReady, batchPeer = ready.readReady, ready.endpoint
	}
	if readReady != nil && batchPeer != nil {
'''),
	('count, err = direct.readReady(packets, sizes)', 'count, err = readReady(packets, sizes)'),
	('eps[i] = direct.endpoint', 'eps[i] = batchPeer'),
)
for _before, _after in RECORD_RECEIVE:
    if NEW.count(_before) != 1:
        raise ValueError('Changed connected UoT receive ownership')
    NEW = NEW.replace(_before, _after, 1)

def blobsha(data):return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
def inputs():return [Path(__file__).resolve(),ROOT/'deploy/prepare-hysteria2-deadlines.py']+STACK.inputs()
# A Darwin physical owner can drain a bounded group without allowing its
# descriptor to escape. A routed, encrypted or synthetic adapter cannot
# opt in by exposing an ordinary UDP reader. Keep Linux batch policy intact.
DARWIN_BIND = (
    ('''type clientBindGeneration struct {''',
     '''type routerVPNPhysicalPacket struct {
	*bufio.UnbindPacketConn
	endpoint  conn.Endpoint
	readReady func([][]byte, []int) (int, error)
}

type clientBindGeneration struct {'''),
    ('''			candidate = bound
			if stream, ok := udpConn.(*uot.Conn); ok {''',
     '''			candidate = bound
			if g.ctx.Value(routerVPNPhysicalKey{}) == true && c.BatchSize() > 1 {
				reader, ok := udpConn.(interface {
					RouterVPNFixedDatagrams(context.Context, net.Conn, netip.AddrPort) func([][]byte, []int) (int, error)
				})
				owner, unbound := bound.(*bufio.UnbindPacketConn)
				if ok && unbound {
					if receive := reader.RouterVPNFixedDatagrams(g.ctx, udpConn, c.connectAddr); receive != nil {
						candidate = &routerVPNPhysicalPacket{owner, remoteEndpoint(c.connectAddr), receive}
					}
				}
			}
			if stream, ok := udpConn.(*uot.Conn); ok {'''),
    ('''		readReady, batchPeer = direct.readReady, direct.endpoint
	} else if ready, ok :=''',
     '''		readReady, batchPeer = direct.readReady, direct.endpoint
	} else if grant, ok := udpConn.PacketConn.(*routerVPNPhysicalPacket); ok {
		readReady, batchPeer = grant.readReady, grant.endpoint
	} else if ready, ok :='''),
)
DARWIN_BATCH = (("func (c *ClientBind) BatchSize() int {", '''type routerVPNPhysicalKey struct{}

func RouterVPNWithPhysicalPackets(ctx context.Context) context.Context {
	return context.WithValue(ctx, routerVPNPhysicalKey{}, true)
}

func (c *ClientBind) BatchSize() int {
	if c.isConnect && c.ctx != nil && c.ctx.Value(routerVPNPhysicalKey{}) == true &&
		c.connectAddr.IsValid() && c.connectAddr.Port() != 0 {
		return 4
	}'''),)

def physical_patch(source, reverse=False):
    for rows in (DARWIN_BIND, DARWIN_BATCH):
        for old, new in (reversed(rows) if reverse else rows):
            before, after = (new, old) if reverse else (old, new)
            if source.count(before) != 1:
                raise ValueError('Unexpected physical WireGuard packet reader')
            source = source.replace(before, after, 1)
    return source


def _read_binding(source):
    if 'routerVPNPhysicalKey' in source:
        old = physical_patch(source, reverse=True)
        if _patch_bind(old) != old or physical_patch(old) != source:
            raise ValueError('Partial physical WireGuard bind patch')
        return source
    return physical_patch(_patch_bind(source))



# Preserve the already verified receive-only projection on upgrade. The
# only new capability is a writer owned by the existing fixed socket.
PHYSICAL_WRITES = (
    ("""type routerVPNPhysicalPacket struct {
	*bufio.UnbindPacketConn""",
     """type routerVPNPhysicalPacket struct {
	*bufio.UnbindPacketConn
	writeReady func([][]byte, int) error"""),
    ("""						candidate = &routerVPNPhysicalPacket{owner, remoteEndpoint(c.connectAddr), receive}""",
     """						grant := &routerVPNPhysicalPacket{UnbindPacketConn: owner, endpoint: remoteEndpoint(c.connectAddr), readReady: receive}
						if sender, ok := udpConn.(interface {
							RouterVPNFixedWriter(context.Context, net.Conn, netip.AddrPort) func([][]byte, int) error
						}); ok {
							grant.writeReady = sender.RouterVPNFixedWriter(g.ctx, udpConn, c.connectAddr)
						}
						candidate = grant"""),
    ("""	var writer N.PacketBatchWriter
	var frames []*buf.Buffer""",
     """	var writeReady func([][]byte, int) error
	if grant, ok := udpConn.PacketConn.(*routerVPNPhysicalPacket); ok && destination == c.connectAddr && len(bufs) > 1 && len(bufs) <= 4 {
		writeReady = grant.writeReady
	}
	var writer N.PacketBatchWriter
	var frames []*buf.Buffer"""),
    ("""		if writer != nil {
			// The queue owns these bytes""",
     """		if writeReady != nil {
			continue
		}
		if writer != nil {
			// The queue owns these bytes"""),
    ("""	if writer != nil {
		if err = g.ctx.Err(); err != nil {""",
     """	if writeReady != nil {
		if err = writeReady(bufs, offset); err != nil {
			udpConn.Close()
		}
		return err
	}
	if writer != nil {
		if err = g.ctx.Err(); err != nil {"""),
)


# A bare Linux physical exit can accept an extra already-queued group.
# Keep the existing four-slot receive protocol for AES, UoT and Darwin.
PHYSICAL_BURST = (
    ('func (c *ClientBind) BatchSize() int {', """type routerVPNPhysicalBurstKey struct{}

func RouterVPNWithPhysicalBurst(ctx context.Context) context.Context {
	return context.WithValue(ctx, routerVPNPhysicalBurstKey{}, true)
}

func (c *ClientBind) BatchSize() int {"""),
    ("""		c.connectAddr.IsValid() && c.connectAddr.Port() != 0 {
		return 4""", """		c.connectAddr.IsValid() && c.connectAddr.Port() != 0 {
		if c.ctx.Value(routerVPNPhysicalBurstKey{}) == true {
			return 8
		}
		return 4"""),
    ('len(bufs) <= 4 {', 'len(bufs) <= c.BatchSize() {'),
    ('len(packets) > 4 || len(sizes)', 'len(packets) > c.BatchSize() || len(sizes)'),
)


def _previous_burst(source):
    original = source
    installed = 'RouterVPNWithPhysicalBurst' in source
    if installed:
        for old, new in reversed(PHYSICAL_BURST):
            if source.count(new) != 1:
                raise ValueError('Partial WireGuard physical burst projection')
            source = source.replace(new, old, 1)
    source = _physical_writer(source)
    for old, new in PHYSICAL_BURST:
        if source.count(old) != 1:
            raise ValueError('Unexpected WireGuard physical burst input')
        source = source.replace(old, new, 1)
    if installed and source != original:
        raise ValueError('WireGuard burst projection drifted')
    return source


# An admitted Linux data peer may return its already fetched group.
# Keep the prior smaller SS, stream, auxiliary and non-Linux contracts.
_RECEIVE_CAPACITY = (
    ('func (c *ClientBind) BatchSize() int {',
     """func (c *ClientBind) BatchSize() int {
	if c.isConnect && c.ctx != nil && c.ctx.Value(routerVPNDirectReceiveKey{}) == 8 &&
		c.connectAddr.Port() != 0 && (c.connectAddr.Addr().IsPrivate() || c.connectAddr.Addr().IsLoopback()) {
		return 8
	}"""),
    ('return context.WithValue(ctx, routerVPNPhysicalBurstKey{}, true)',
     '''return context.WithValue(ctx, routerVPNPhysicalBurstKey{}, 24)
}

func routerVPNOrderedReceive(ctx context.Context) context.Context {
	if ctx.Value(routerVPNPhysicalBurstKey{}) == 8 {
		return context.WithValue(ctx, routerVPNDirectReceiveKey{}, 8)
	}
	return RouterVPNWithDirectReceive(ctx)
}

func RouterVPNWithPhysicalSSBurst(ctx context.Context) context.Context {
	return context.WithValue(ctx, routerVPNPhysicalBurstKey{}, 8)'''),
    ('''		if c.ctx.Value(routerVPNPhysicalBurstKey{}) == true {
			return 8
		}''',
     '''		if n, _ := c.ctx.Value(routerVPNPhysicalBurstKey{}).(int); n == 8 || n == 24 {
			return n
		}'''),
)


def _receive_capacity(source):
    original = source
    installed = 'RouterVPNWithPhysicalSSBurst' in source
    if installed:
        for old, new in reversed(_RECEIVE_CAPACITY):
            if source.count(new) != 1:
                raise ValueError('Incomplete WireGuard receive capacity')
            source = source.replace(new, old, 1)
    source = _previous_burst(source)
    for old, new in _RECEIVE_CAPACITY:
        if source.count(old) != 1:
            raise ValueError('Unexpected WireGuard receive capacity input')
        source = source.replace(old, new, 1)
    if installed and original != source:
        raise ValueError('Changed WireGuard receive capacity')
    return source


# Accept the complete prior physical projection on upgrade. The
# underlying bind policy still validates the unmodified dependency.
_PHYSICAL_SEND_GROUPS = (
    ('''	var writeReady func([][]byte, int) error
	if grant, ok := udpConn.PacketConn.(*routerVPNPhysicalPacket); ok && destination == c.connectAddr && len(bufs) > 1 && len(bufs) <= c.BatchSize() {
		writeReady = grant.writeReady
	}''',
     '''	var writeReady func([][]byte, int) error
	var writeWidth int
	if grant, ok := udpConn.PacketConn.(*routerVPNPhysicalPacket); ok && grant.writeReady != nil &&
		destination == c.connectAddr && len(bufs) > 1 && len(bufs) <= conn.IdealBatchSize {
		// InputPackets forms send groups up to IdealBatchSize. The
		// protected reader's smaller capacity is a per-call limit only.
		writeWidth = c.BatchSize()
		if writeWidth >= 3 {
			if offset < 0 {
				return errors.New("invalid WireGuard physical offset")
			}
			for _, b := range bufs {
				if len(b) <= offset || len(b)-offset > 65507 {
					return errors.New("invalid WireGuard physical datagram")
				}
			}
			writeReady = grant.writeReady
		}
	}'''),
    ('''	if writeReady != nil {
		if err = writeReady(bufs, offset); err != nil {
			udpConn.Close()
		}
		return err
	}''',
     '''	if writeReady != nil {
		// Preserve order and leave at least two datagrams for the
		// final call. Never submit an accepted prefix a second time.
		for len(bufs) != 0 {
			if err := g.ctx.Err(); err != nil {
				return errors.Join(net.ErrClosed, err)
			}
			n := min(len(bufs), writeWidth)
			if len(bufs)-n == 1 {
				n--
			}
			if err = writeReady(bufs[:n:n], offset); err != nil {
				udpConn.Close()
				return err
			}
			bufs = bufs[n:]
		}
		return nil
	}'''),
)

def patch(source):
    original = source
    installed = 'var writeWidth int' in source
    if installed:
        for old, new in reversed(_PHYSICAL_SEND_GROUPS):
            if source.count(new) != 1:
                raise ValueError('Incomplete WireGuard physical send group')
            source = source.replace(new, old, 1)
    source = _receive_capacity(source)
    for old, new in _PHYSICAL_SEND_GROUPS:
        if source.count(old) != 1:
            raise ValueError('Unexpected WireGuard physical send group input')
        source = source.replace(old, new, 1)
    if installed and original != source:
        raise ValueError('Changed WireGuard physical send group')
    return source


def _physical_writer(source):
    original = source
    installed = 'RouterVPNFixedWriter' in source
    if installed:
        for old, new in reversed(PHYSICAL_WRITES):
            if source.count(new) != 1:
                raise ValueError('Incomplete fixed WireGuard packet writer')
            source = source.replace(new, old, 1)
    source = _read_binding(source)
    for old, new in PHYSICAL_WRITES:
        if source.count(old) != 1:
            raise ValueError('Unexpected fixed WireGuard packet writer source')
        source = source.replace(old, new, 1)
    if installed and original != source:
        raise ValueError('Unrecognized fixed WireGuard packet writer')
    return source


def _patch_bind(source):
    original=source
    if source.count(NEW)==1:
        original=source.replace(NEW,OLD,1).replace(BATCH_NEW,BATCH_OLD,1)
    elif source.count(SCALAR_RECEIVE_NEW)==1:
        original=source.replace(SCALAR_RECEIVE_NEW,OLD,1).replace(BATCH_NEW,BATCH_OLD,1)
    elif source.count(WRITE_BATCH_NEW)==1:
        original=source.replace(WRITE_BATCH_NEW,OLD,1).replace(BATCH_NEW,BATCH_OLD,1)
    elif source.count(ORDERED_NEW)==1:
        original=source.replace(ORDERED_NEW,OLD,1)
    elif source.count(SINGLE_PACKET_NEW)==1:
        original=source.replace(SINGLE_PACKET_NEW,OLD,1)
    elif source.count(PREVIOUS_NEW)==1:
        original=source.replace(PREVIOUS_NEW,OLD,1)
    elif source.count(LEGACY_NEW)==1:
        original=source.replace(LEGACY_NEW,LEGACY_OLD,1)
    if blobsha(original.encode())!=SOURCE_SHA or original.count(OLD)!=1:
        raise ValueError("Pinned WireGuard bind source differs; refusing a partial or unrelated edit")
    if original.count(BATCH_OLD)!=1:raise ValueError("Missing exact WireGuard receive capacity")
    result=original.replace(OLD,NEW,1).replace(BATCH_OLD,BATCH_NEW,1)
    ordered=original.replace(OLD,ORDERED_NEW,1)
    legacy=original.replace(LEGACY_OLD,LEGACY_NEW,1)
    previous=original.replace(OLD,PREVIOUS_NEW,1)
    single=original.replace(OLD,SINGLE_PACKET_NEW,1)
    batched=original.replace(OLD,WRITE_BATCH_NEW,1).replace(BATCH_OLD,BATCH_NEW,1)
    connected=original.replace(OLD,SCALAR_RECEIVE_NEW,1).replace(BATCH_OLD,BATCH_NEW,1)
    if source not in (original,legacy,previous,single,ordered,batched,connected,result):raise ValueError("Partial WireGuard bind correction")
    return result

ENDPOINT_SOURCE_SHA = '20edc21a2c31b34075e529621c337a9f0b2a775b'
ENDPOINT_OLD = '\te.device = wgDevice'
ENDPOINT_NEW = '''	// A dependent endpoint may send through this device as soon as Start
	// returns. Join the original TUN-up transition so its peer is running:
	// WireGuard otherwise drops an early injected packet and the next hop
	// cannot retransmit its first handshake until the normal retry timer.
	// Keep this after resolver installation for hostname peers.
	if err = wgDevice.Up(); err != nil {
		wgDevice.Close()
		return E.Cause(err, "start wireguard")
	}
	e.device = wgDevice'''

PEER_STOCK = "\t\tbind = NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, isConnect, connectAddr, reserved)"
PEER_READY = """		bindContext := e.options.Context
		if source, ok := e.tunDevice.(interface{ RouterVPNOrderedFrames() bool }); ok && source.RouterVPNOrderedFrames() {
			bindContext = RouterVPNWithDirectReceive(bindContext)
		}
		bind = NewClientBind(bindContext, e.options.Logger, e.options.Dialer, isConnect, connectAddr, reserved)"""

PREVIOUS_PEER_READY = PEER_READY
PEER_READY = PEER_READY.replace('RouterVPNWithDirectReceive(bindContext)', 'routerVPNOrderedReceive(bindContext)')


def patch_endpoint(source):
    if PREVIOUS_PEER_READY in source:
        if source.count(PREVIOUS_PEER_READY) != 1 or PEER_READY in source:
            raise ValueError('Incomplete WireGuard stream upgrade')
        source = source.replace(PREVIOUS_PEER_READY, PEER_READY, 1)
    original = source.replace(ENDPOINT_NEW, ENDPOINT_OLD, 1) if source.count(ENDPOINT_NEW) == 1 else source
    original = original.replace(PEER_READY,PEER_STOCK,1)
    if original.count(PEER_STOCK)!=1 or blobsha(original.encode()) != ENDPOINT_SOURCE_SHA or original.count(ENDPOINT_OLD) != 1:
        raise ValueError("Pinned WireGuard endpoint differs; refusing a partial startup correction")
    result = original.replace(ENDPOINT_OLD, ENDPOINT_NEW, 1)
    prior=result
    result=prior.replace(PEER_STOCK,PEER_READY,1)
    if source not in (original,prior,result):
        raise ValueError("Partial WireGuard endpoint startup correction")
    return result

# The receive queue has one producer per encrypted container, one
# completion and one owner at a time. As in the AWG adapter, the TUN can
# take already decrypted neighbours without growing the socket read.
PRE_RETURN = GRO_MODULE
RECEIVE_PATH = 'device/receive.go'
GRO_MODULE = MODULE_OWNER.previous_module_copy(PRE_RETURN)
GRO_MODULE['upgrade_from'] = (PRE_RETURN, RECEIVE_PATH)
GRO_MODULE['guards'][RECEIVE_PATH] = 'aa66125dbedb8162844e1388a82d88b68ffcafe6'
GRO_MODULE['patches'][RECEIVE_PATH] = ((
'''type QueueInboundElementsContainer struct {
	// filling is a one-shot barrier signaling decryption→receive
	// handoff. RoutineReceiveIncoming calls Add(1) before sending the
	// container down the decryption and inbound queues; RoutineDecryption
	// calls Done after decrypting; RoutineSequentialReceiver calls Wait
	// before reading the decrypted packets.
	filling sync.WaitGroup''',
'''// The producer locks before publishing. One decryption worker unlocks.
// A nonblocking check can only acquire a completed container. The normal
// consumer and the independent retirement drain both retain Wait.
type routerVPNInboundGate struct{ sync.Mutex }

func (g *routerVPNInboundGate) Wait() {
	g.Lock()
	g.Unlock()
}

type QueueInboundElementsContainer struct {
	filling routerVPNInboundGate'''),
('elemsContainer.filling.Add(1)', 'elemsContainer.filling.Lock()'),
('elemsContainer.filling.Done()', 'elemsContainer.filling.Unlock()'),
('''	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.inbound.c {
		if elemsContainer == nil {
			return
		}
		peer.processInboundContainer(elemsContainer, bufs[:0])
	}
}

// processInboundContainer waits for the decryption routine to finish
// filling elemsContainer, then writes the valid packets to the TUN
// device and returns the container to the pool.
//
// scratch is a length-0 slice used to assemble the per-packet buffers
// passed to tun.device.Write; its backing array is reused across calls.
func (peer *Peer) processInboundContainer(elemsContainer *QueueInboundElementsContainer, scratch [][]byte) {
	// Invariants from RoutineSequentialReceiver; all should be unreachable.
	if len(scratch) != 0 || cap(scratch) == 0 {
		panic(fmt.Sprintf("processInboundContainer: scratch must be empty with non-zero cap; got len=%d cap=%d",
			len(scratch), cap(scratch)))
	}
	if cap(scratch) < len(elemsContainer.elems) {
		panic(fmt.Sprintf("processInboundContainer: scratch cap %d < elems %d",
			cap(scratch), len(elemsContainer.elems)))
	}

	device := peer.device
	defer device.PutInboundElementsContainer(elemsContainer)

	// Wait for RoutineDecryption to finish filling the container. After
	// Wait returns we have happens-before with that goroutine and are the
	// sole owner of the container until Put hands it back to the pool.
	elemsContainer.filling.Wait()
	elems := elemsContainer.elems''',
'''	sink, _ := device.tun.device.(interface{ RouterVPNReadyReturnLimit() int })
	bufs := make([][]byte, 0, max(maxBatchSize, 8))
	var slots [8]*QueueInboundElementsContainer
	var carry *QueueInboundElementsContainer
	for {
		first := carry
		carry = nil
		if first == nil {
			first = <-peer.queue.inbound.c
		}
		if first == nil {
			return
		}
		first.filling.Wait()
		limit := 1
		if sink != nil {
			limit = min(len(slots), sink.RouterVPNReadyReturnLimit())
		}
		n, pending, end := routerVPNReadyInbound(first, peer.queue.inbound.c, limit, &slots)
		carry = pending
		for _, container := range slots[:n] {
			bufs = peer.routerVPNAppendInbound(container, bufs)
		}
		if len(bufs) != 0 {
			_, err := device.tun.device.Write(bufs, MessageTransportOffsetContent)
			if err != nil && !device.isClosed() {
				device.log.Errorf("Failed to write packets to TUN device: %v", err)
			}
		}
		clear(bufs)
		bufs = bufs[:0]
		for i, container := range slots[:n] {
			for _, elem := range container.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutInboundElement(elem)
			}
			device.PutInboundElementsContainer(container)
			slots[i] = nil
		}
		if end {
			return
		}
	}
}

// Never wait on, reorder or skip a busy head. The next ordinary cycle
// owns it even when it wouldn't fit in the remaining space this time.
func routerVPNReadyInbound(first *QueueInboundElementsContainer, q <-chan *QueueInboundElementsContainer, limit int, slots *[8]*QueueInboundElementsContainer) (int, *QueueInboundElementsContainer, bool) {
	slots[0] = first
	n := 1
	free := limit - len(first.elems)
	for n < len(slots) && free > 0 {
		select {
		case next := <-q:
			if next == nil {
				return n, nil, true
			}
			if !next.filling.TryLock() {
				return n, next, false
			}
			next.filling.Unlock()
			if len(next.elems) > free {
				return n, next, false
			}
			slots[n] = next
			n++
			free -= len(next.elems)
		default:
			return n, nil, false
		}
	}
	return n, nil, false
}

// Keep replay, source authorization, timer and accounting decisions
// scoped to each original container before joining the TUN write.
func (peer *Peer) routerVPNAppendInbound(elemsContainer *QueueInboundElementsContainer, scratch [][]byte) [][]byte {
	if cap(scratch)-len(scratch) < len(elemsContainer.elems) {
		panic(fmt.Sprintf("inbound buffer budget %d < elems %d", cap(scratch)-len(scratch), len(elemsContainer.elems)))
	}
	device := peer.device
	elems := elemsContainer.elems'''),
('''	if len(scratch) > 0 {
		_, err := device.tun.device.Write(scratch, MessageTransportOffsetContent)
		if err != nil && !device.isClosed() {
			device.log.Errorf("Failed to write packets to TUN device: %v", err)
		}
	}
	for _, elem := range elems {
		device.PutMessageBuffer(elem.buffer)
		device.PutInboundElement(elem)
	}
}''','''	return scratch
}'''),
)

# Eight ready slots can each hold a complete four-record socket read.
# The cap is a packet count. The independent container bound still keeps a
# single wakeup finite and the first busy slot still terminates the scan.
PRIOR_READY = GRO_MODULE
GRO_MODULE = MODULE_OWNER.previous_module_copy(PRIOR_READY)
GRO_MODULE['upgrade_from'] = (PRIOR_READY, RECEIVE_PATH)
GRO_MODULE['patches'][RECEIVE_PATH] += (
    ('make([][]byte, 0, max(maxBatchSize, 8))', 'make([][]byte, 0, max(maxBatchSize, 32))'),
    ('limit = min(len(slots), sink.RouterVPNReadyReturnLimit())',
     'limit = min(32, sink.RouterVPNReadyReturnLimit())'),
)

PORT_SHA = 'f410bad52c699e0108297dfb5122309889239d64'
PORT_EDITS = (
('''	"sync/atomic"''','''	"sync"
	"sync/atomic"'''),
('''func (e *Endpoint) WritePackets(packets [][]byte) error {''',
'''// InputPackets copies every routed payload before it returns. Hold the
// descriptors through any unmatched-packet processing and clear references
// before returning the short vector to its pool.
type routerVPNPortInput struct {
	items [16]device.InputPacketRef
	refs  [16]*device.InputPacketRef
}

var routerVPNPortInputs = sync.Pool{New: func() any { return new(routerVPNPortInput) }}

func (b *routerVPNPortInput) release(n int) {
	clear(b.items[:n])
	clear(b.refs[:n])
	routerVPNPortInputs.Put(b)
}

func (e *Endpoint) WritePackets(packets [][]byte) error {'''),
('''	packetRefs := make([]*device.InputPacketRef, 0, len(packets))
	refs := make([]device.InputPacketRef, len(packets))
	packetSlices := make([][]byte, len(packets))''','''	var packetRefs []*device.InputPacketRef
	var refs []device.InputPacketRef
	if n := len(packets); n > 0 && n <= 16 && e.returnDevice != nil && e.returnDevice.RouterVPNReadyReturnLimit() > 1 {
		group := routerVPNPortInputs.Get().(*routerVPNPortInput)
		defer group.release(n)
		packetRefs, refs = group.refs[:0:n], group.items[:n:n]
	} else {
		packetRefs = make([]*device.InputPacketRef, 0, n)
		refs = make([]device.InputPacketRef, n)
	}'''),
('''		packetSlices[i] = packet
		refs[i] = device.InputPacketRef{
			Destination:  destination,
			PacketSlices: packetSlices[i : i+1],''','''		refs[i] = device.InputPacketRef{
			Destination:  destination,
			PacketSlices: packets[i : i+1 : i+1],'''),
('''func (d *returnDeviceWrapper) Write(bufs [][]byte, offset int) (int, error) {''',
'''// Only the protected Linux TUN implementation finishes its entire
// authenticated return synchronously and confirms the same writer.
func (d *returnDeviceWrapper) RouterVPNReadyReturnLimit() int {
	if s := d.state.Load(); s != nil && s.headroom == 10 {
		if owner, ok := s.returnPath.(interface{ RouterVPNImmediateReturn(tun.Return) bool }); ok && owner.RouterVPNImmediateReturn(s.returnPath) {
			return 8
		}
	}
	return 1
}

type routerVPNPortBatch [8][]byte

var routerVPNPortBatches = sync.Pool{New: func() any { return new(routerVPNPortBatch) }}

func (b *routerVPNPortBatch) release(n int) {
	clear(b[:n])
	routerVPNPortBatches.Put(b)
}

func (d *returnDeviceWrapper) Write(bufs [][]byte, offset int) (int, error) {'''),
('''	packets := make([][]byte, len(bufs))
	for i, packet := range bufs {''','''	var packets [][]byte
	if n := len(bufs); n <= 8 && d.RouterVPNReadyReturnLimit() > 1 && d.state.Load() == state {
		group := routerVPNPortBatches.Get().(*routerVPNPortBatch)
		defer group.release(n)
		packets = group[:n:n]
	} else {
		packets = make([][]byte, n)
	}
	for i, packet := range bufs {'''),
)

# The port authorizes wider returns only for its synchronous Linux owner.
# An upgrade must match the complete previous or current adapter.
READY_PORT_EDITS = (
    ('return 8\n\t\t}', 'return 32\n\t\t}'),
    ('type routerVPNPortBatch [8][]byte', 'type routerVPNPortBatch [32][]byte'),
    ('n <= 8 && d.RouterVPNReadyReturnLimit()', 'n <= 32 && d.RouterVPNReadyReturnLimit()'),
)


def patch_port(s):
    w = s
    for old, new in reversed(READY_PORT_EDITS):
        if w.count(new) == 1:
            w = w.replace(new, old, 1)
    for old, new in reversed(PORT_EDITS):
        if w.count(new) == 1:
            w = w.replace(new, old, 1)
    if blobsha(w.encode()) != PORT_SHA:
        raise ValueError('Unexpected native WireGuard return port')
    original = w
    for old, new in PORT_EDITS:
        if w.count(old) != 1:
            raise ValueError('WireGuard return ownership changed')
        w = w.replace(old, new, 1)
    prior = w
    for old, new in READY_PORT_EDITS:
        if w.count(old) != 1:
            raise ValueError('WireGuard return budget changed')
        w = w.replace(old, new, 1)
    if s not in (original, prior, w):
        raise ValueError('Incomplete WireGuard return patch')
    return w


def prepare(vendor):
    # An existing exact pre-handshake copy must take its earlier verified
    # timer upgrade before the separately verified receive-file update.
    directory = Path(vendor) / PRE_RETURN['copy']
    if directory.is_dir() and not directory.is_symlink() and directory.resolve() == directory:
        try:
            MODULE_OWNER.verify_tree(PRE_HANDSHAKE, directory)
        except ValueError:
            pass
        else:
            MODULE_OWNER.prepare(vendor, modules=(PRE_RETURN,))
        try:
            MODULE_OWNER.verify_tree(PRE_RETURN, directory)
        except ValueError:
            pass
        else:
            MODULE_OWNER.prepare(vendor, modules=(PRIOR_READY,))
    MODULE_OWNER.prepare(vendor, modules=(GRO_MODULE,))
    STACK.prepare(vendor)
    file=Path(vendor)/"transport/wireguard/client_bind.go"
    if file.is_symlink():raise ValueError("WireGuard bind source is a symlink")
    endpoint=file.with_name("endpoint.go")
    if endpoint.is_symlink():raise ValueError("WireGuard endpoint source is a symlink")
    endpoint_result=patch_endpoint(endpoint.read_text())
    port=file.with_name("port.go")
    if port.is_symlink() or not port.is_file() or not port.resolve().is_relative_to(Path(vendor).resolve()):
        raise ValueError("Unsafe WireGuard return port")
    port_result=patch_port(port.read_text())
    result=patch(file.read_text())
    file.write_text(result)
    endpoint.write_text(endpoint_result)
    port.write_text(port_result)
    print("Verified WireGuard original bind lifecycle and connection publication")

def verify(vendor):
    MODULE_OWNER.verify(vendor, modules=(GRO_MODULE,))
    port=Path(vendor)/"transport/wireguard/port.go"
    if (port.is_symlink() or not port.is_file() or not port.resolve().is_relative_to(Path(vendor).resolve())
            or patch_port(port.read_text()) != port.read_text()):
        raise ValueError("WireGuard return port is not the complete prepared source")
