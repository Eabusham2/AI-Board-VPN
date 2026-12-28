//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// mmsghdr is 64 bytes on these two Linux targets. A full UDP quarantine
// for each slot preserves the existing small-caller truncation behavior.
type desktopFixedMessage struct {
	header unix.Msghdr
	size   uint32
	_      uint32
}

const desktopFixedWidth = 4

// A routed Linux interface may deliver one encrypted record per receive
// instead of a GRO group. Drain only immediately available kernel records.
// Only eligible Linux packet engines accept the whole ready burst.
// Scalar consumers still take a single datagram per read.
const desktopKernelReadWidth = 2 * desktopFixedWidth

// Only an admitted physical tunnel can offer this many receive slots.
// The individual path budget still determines how many records to fetch.
// Scalar transmit vectors and the local Naive socket stay bounded at eight.
const desktopFetchLimit = 24

type desktopFixedReader struct {
	targetBytes int
	nextSlots   int
	coalesced   bool
	peer        netip.AddrPort
	raw         syscall.RawConn
	receive     func(uintptr) bool
	frames      [desktopFetchLimit]desktopFixedMessage
	iov         [desktopFetchLimit]unix.Iovec
	names       [desktopFetchLimit][unix.SizeofSockaddrInet6]byte
	wire        [desktopFixedWidth][65535]byte
	overflow    [][65535]byte
	fullReads   uint8
	readyPrefix uint32 // bytes already drained from a full four-record read

	head, end, limit int
	errno            syscall.Errno
	fallback         bool
	gro              *desktopUDPGRO
}

// Reuse the UDPConn's poller, so its read deadline and closure still wake
// an empty read. MSG_DONTWAIT also prevents waiting for any suffix.
func (r *desktopFixedReader) poll(fd uintptr) bool {
	for {
		if r.gro != nil && r.gro.scalar {
			n, _, errno := unix.Syscall(unix.SYS_RECVMSG, fd, uintptr(unsafe.Pointer(&r.frames[0].header)), unix.MSG_DONTWAIT)
			runtime.KeepAlive(r)
			if errno == unix.EINTR {
				continue
			}
			r.frames[0].size = uint32(n)
			r.end, r.errno = 1, errno
			return errno != unix.EAGAIN
		}
		n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.frames[0])),
			uintptr(r.limit), unix.MSG_DONTWAIT, 0, 0)
		runtime.KeepAlive(r)
		if errno == unix.EINTR {
			continue
		}
		if r.gro != nil && errno != 0 && (errno == unix.ENOSYS || errno == unix.EPERM || errno == unix.EOPNOTSUPP) {
			// Never use ReadFrom on a GRO socket. recvmsg preserves
			// the segment metadata even if recvmmsg isn't available.
			r.gro.scalar = true
			continue
		}
		// A tail is evidence of an existing burst only if the descriptor
		// never went idle. A new arrival after a poll wait starts afresh.
		if errno == unix.EAGAIN {
			r.readyPrefix = 0
		}
		r.end, r.errno = int(n), errno
		return errno != unix.EAGAIN
	}
}

func (r *desktopFixedReader) record(i int) []byte {
	if i < desktopFixedWidth {
		return r.wire[i][:]
	}
	return r.overflow[i-desktopFixedWidth][:]
}

func (r *desktopFixedReader) wipe() {
	clear(r.wire[:])
	clear(r.overflow)
	clear(r.names[:])
	r.resetBurst()
	r.end, r.head = 0, 0
	if r.gro != nil {
		r.gro.offset = 0
		r.gro.source = netip.AddrPort{}
	}
}

// The caller has already admitted the protected data peer. These are
// per-socket receive targets, in encrypted bytes, not interface settings,
// SO_RCVBUF values or a requirement to wait for a complete group. They
// never apply to a DNS socket, a negotiating peer or an auxiliary relay.
func (o *DesktopLinuxSocketOptions) receiveTarget(peer netip.AddrPort) int {
	if !o.UnwrappedTunnelUDP || !o.BufferTunnelUDP || o.HostProtectionOff ||
		!peer.IsValid() || o.PressurePeer != peer || peer.Port() == 0 || peer.Port() == 53 || peer.Port() == 853 {
		return 0
	}
	switch {
	case o.ProxyBatchPeer == peer && !o.PhysicalBatchPeer.IsValid():
		if o.NaiveH3UDP {
			return 10 << 10
		}
		return 6 << 10 // Hysteria2, including its captured packet lane
	case o.PhysicalBatchPeer == peer && !o.ProxyBatchPeer.IsValid() && !o.PeerOnlyBuffer && !o.NaiveH3UDP:
		switch {
		case o.AWGPQPressure:
			return 16 << 10
		case o.PQWireGuardUDP:
			return 24 << 10
		case o.AWGFastUDP && o.BurstDataPeer == peer:
			return 24 << 10
		case o.AWGStrongUDP && o.BurstDataPeer == peer:
			return 16 << 10
		case !o.BurstDataPeer.IsValid() && !o.AWGFastUDP && !o.AWGStrongUDP:
			return 20 << 10
		}
	}
	return 0
}

func (r *desktopFixedReader) resetBurst() {
	r.fullReads, r.readyPrefix = 0, 0
	r.nextSlots, r.coalesced = 0, false
}

func (r *desktopFixedReader) readWidth(left, width int) int {
	physical := width == desktopFetchLimit
	width = min(left, width, desktopFixedWidth)
	if r.coalesced && r.nextSlots > 0 {
		// The native Linux tunnel bind reads two ready GRO records.
		// Only the full physical bind offers this many delivery slots.
		// A byte budget for individual datagrams must not serialize the
		// pair. recvmmsg still returns immediately with a single record.
		if physical {
			return min(width, max(2, r.nextSlots))
		}
		return min(width, r.nextSlots)
	}
	if width < desktopFixedWidth || r.fullReads < 2 {
		return width
	}
	slots := desktopKernelReadWidth
	if r.nextSlots > 0 {
		slots = r.nextSlots
	}
	slots = min(left, slots)
	// Lazy reserve only for a proven burst. Keep full datagram slots so
	// unexpected large or coalesced records can never be truncated.
	if extra := slots - desktopFixedWidth; extra > len(r.overflow) {
		r.overflow = make([][65535]byte, extra)
	}
	return slots
}

func (r *desktopFixedReader) fill(limit int) error {
	r.head, r.end, r.limit, r.errno = 0, 0, min(limit, len(r.frames)), 0
	for i := range r.limit {
		storage := r.record(i)
		r.iov[i] = unix.Iovec{Base: &storage[0], Len: uint64(len(storage))}
		r.frames[i] = desktopFixedMessage{header: unix.Msghdr{
			Name: &r.names[i][0], Namelen: uint32(len(r.names[i])), Iov: &r.iov[i], Iovlen: 1,
		}}
		if r.gro != nil {
			h := &r.frames[i].header
			h.Control = &r.gro.control[i][0]
			h.SetControllen(len(r.gro.control[i]))
		}
	}
	if err := r.raw.Read(r.receive); err != nil {
		return err
	}
	if r.errno != 0 {
		// Retry with the scalar reader ONLY when the kernel explicitly
		// refused the system call without consuming a single datagram.
		if r.gro == nil && r.end == -1 && (r.errno == unix.ENOSYS || r.errno == unix.EOPNOTSUPP || r.errno == unix.EPERM) {
			return errDesktopFixedUnsupported
		}
		return os.NewSyscallError("recvmmsg", r.errno)
	}
	if r.end < 1 || r.end > r.limit {
		return errors.New("invalid protected UDP receive count")
	}
	var payload, largest uint32
	for i := range r.end {
		m := &r.frames[i]
		payload += m.size
		largest = max(largest, m.size)
		if m.size > uint32(len(r.record(i))) || m.header.Flags&unix.MSG_TRUNC != 0 {
			return errors.New("invalid protected UDP receive length")
		}
		if r.gro != nil {
			if err := r.gro.parse(i, m); err != nil {
				return err
			}
		}
	}
	// A burst of six datagrams arrives as 4 + 2 at the initial width.
	// Counting consecutive full vectors alone keeps splitting every burst
	// of five to seven. Count an immediately ready tail, and keep an
	// expanded read while it is still doing more than four slots' work.
	// Neither the read nor the handoff waits for more packets.
	// Size the next fetch from data already received. A small ACK must
	// not grow the reserve or enlarge a peer's packet authority.
	r.coalesced = false
	if r.targetBytes > 0 {
		if largest < 256 {
			// Consecutive short control packets cannot establish bulk demand.
			r.resetBurst()
			return nil
		}
		r.nextSlots = max(desktopFixedWidth, min(desktopFetchLimit, r.targetBytes/max(1024, int(largest))))
	}
	previous := r.readyPrefix
	r.readyPrefix = 0
	if r.gro != nil {
		for _, stride := range r.gro.stride[:r.end] {
			if stride != 0 {
				if r.targetBytes > 0 {
					r.coalesced = true
					r.nextSlots = max(1, min(desktopFixedWidth, r.targetBytes/int(largest)))
				}
				r.fullReads = 0
				return nil
			}
		}
	}
	const bulkBytes = 6 << 10
	switch {
	case r.limit >= desktopFixedWidth && r.end == r.limit:
		r.fullReads = min(r.fullReads+1, 2)
		if r.limit == desktopFixedWidth {
			r.readyPrefix = payload
		}
	case r.end > desktopFixedWidth && payload >= bulkBytes:
		r.fullReads = 2
	case r.limit == desktopFixedWidth && r.fullReads == 1 && previous > 0 && previous+payload >= bulkBytes:
		r.fullReads = 2
	default:
		r.fullReads = 0
	}
	return nil
}

func (r *desktopFixedReader) sender() netip.AddrPort {
	h := &r.frames[r.head].header
	a := &r.names[r.head]
	port := binary.BigEndian.Uint16(a[2:4])
	switch binary.NativeEndian.Uint16(a[:2]) {
	case unix.AF_INET:
		if h.Namelen == unix.SizeofSockaddrInet4 {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(a[4:8])), port)
		}
	case unix.AF_INET6:
		if h.Namelen == unix.SizeofSockaddrInet6 && binary.NativeEndian.Uint32(a[24:28]) == 0 {
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte(a[8:24])), port)
		}
	}
	return netip.AddrPort{}
}

// RouterVPNFixedDatagrams allows the current protected UDP owner to read
// immediately available packets in one system call. Both readers share
// one ordered quarantine and the original physical socket policy.
func (c *desktopConnectedPacket) RouterVPNFixedDatagrams(ctx context.Context, exact net.Conn, target netip.AddrPort) func([][]byte, []int) (int, error) {
	raw, udp := c.fixedSocket(ctx, exact, target)
	if udp == nil {
		return nil
	}
	p, s := c.packet, c.packet.socket
	p.readMu.Lock()
	r, ok := p.ready.(*desktopFixedReader)
	if p.ready == nil {
		r = p.installFixedReader(raw, target)
	} else if !ok || r.peer != target {
		p.readMu.Unlock()
		return nil
	}
	limit := desktopKernelReadWidth
	if r.targetBytes > 0 {
		// fixedSocket has verified the bare data peer. The raw SS peer has
		// no tunnel target, and no stream or QUIC socket can enter here.
		limit = desktopFetchLimit
	}
	p.readMu.Unlock()
	return func(packets [][]byte, sizes []int) (int, error) {
		if len(packets) == 0 || len(packets) > limit || len(sizes) < len(packets) {
			return 0, io.ErrShortBuffer
		}
		// The admitted readers each offer full-size frames.
		// Refuse short callers before consuming even the first datagram.
		for _, packet := range packets {
			if len(packet) < len(r.wire[0]) {
				return 0, io.ErrShortBuffer
			}
		}
		if ctx.Err() != nil {
			return 0, net.ErrClosed
		}
		p.readMu.Lock()
		n, e := r.read(ctx, p, udp, packets, sizes)
		p.readMu.Unlock()
		if e == errDesktopFixedUnsupported {
			if ctx.Err() != nil {
				return 0, net.ErrClosed
			}
			// No packet consumed. Resume the regular receive path on an
			// older kernel with identical grant checks and read deadline.
			m, err := c.Read(packets[0])
			if err != nil {
				return 0, err
			}
			if ctx.Err() != nil || !s.allowed(target) {
				clear(packets[0][:m])
				return 0, net.ErrClosed
			}
			sizes[0] = m
			return 1, nil
		}
		return n, e
	}
}

// Reads and writes have identical authority. Only a dedicated socket for
// the single enrolled data peer can opt in, never a control or DNS socket.
func (c *desktopConnectedPacket) fixedSocket(ctx context.Context, exact net.Conn, target netip.AddrPort) (syscall.RawConn, *net.UDPConn) {
	if ctx == nil || ctx.Err() != nil || c == nil || exact != c || c.packet == nil || c.remote == nil ||
		!target.IsValid() || !target.Addr().IsGlobalUnicast() || target.Addr().Is4In6() || target.Addr().Zone() != "" ||
		target.Port() == 0 || target.Port() == 53 || target.Port() == 853 ||
		c.remote.Port != int(target.Port()) || c.remote.AddrPort() != target {
		return nil, nil
	}
	p, s := c.packet, c.packet.socket
	if !p.connected || s == nil || s.remote != target || s.network != "udp" || s.parent != nil || s.scopedPolicy != nil ||
		s.applicationCurrent != nil || s.ctx == nil || s.ctx.Err() != nil || s.broker == nil {
		return nil, nil
	}
	policy, ok := s.broker.policy.(*DesktopLinuxSocketPolicy)
	if !ok || policy == nil || s.broker.source != policy || s.binding.Owner != policy.owner ||
		s.broker.owner != policy.owner || s.broker.capture != policy.capture {
		return nil, nil
	}
	o := &policy.options
	if !o.BufferTunnelUDP || !o.UnwrappedTunnelUDP || o.HostProtectionOff || o.PressurePeer != target ||
		o.NaiveH3UDP || o.PhysicalBatchPeer != target {
		return nil, nil
	}
	udp, ok := s.packet.(*net.UDPConn)
	if !ok || udp == nil || udp.RemoteAddr() != nil {
		return nil, nil
	}
	local, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || local.AddrPort() != s.local || s.local.Addr() != s.binding.LocalAddress ||
		s.local.Port() == 0 || s.local.Addr().Is4() != target.Addr().Is4() || !s.allowed(target) {
		return nil, nil
	}
	s.mu.Lock()
	eligible := !s.closing && len(s.peers) == 1 && s.peers[target] != nil
	s.mu.Unlock()
	if !eligible {
		return nil, nil
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return nil, nil
	}
	return raw, udp
}

func (r *desktopFixedReader) erase() {
	r.resetBurst()
	for i := 0; i < r.end; i++ {
		clear(r.record(i)[:r.frames[i].size])
		clear(r.names[i][:])
	}
	if r.gro != nil {
		r.gro.offset = 0
		r.gro.source = netip.AddrPort{}
	}
	r.end, r.head = 0, 0
}

// The kernel-facing socket is unconnected. Quarantine every record, filter
// each source, and sample queue pressure at the original packet cadence.
// A ready suffix stays quarantined. Each returned packet is authorized anew.
func (r *desktopFixedReader) read(ctx context.Context, p *desktopSocketPacket, udp *net.UDPConn, packets [][]byte, sizes []int) (int, error) {
	return r.deliver(ctx, p, udp, packets, sizes, nil)
}

// Callers hold the original read lock. An owned, synchronous Unix write
// can use the individual validated slices until that write returns.
// No socket, application buffer or unvalidated datagram crosses this boundary.
func (r *desktopFixedReader) deliver(ctx context.Context, p *desktopSocketPacket, udp *net.UDPConn, packets [][]byte, sizes []int, sink *desktopNaiveSink) (int, error) {
	width := len(packets)
	if sink != nil {
		width = desktopKernelReadWidth
	}
	return r.deliverReady(ctx, p, udp, packets, sizes, sink, width)
}

// The kernel has already returned this second record. Do not borrow
// space from the next delivery or widen a sequence of scalar datagrams.
// take still checks the full source address of the new record.
func (r *desktopFixedReader) readyGROPair(first, space int) bool {
	g := r.gro
	if g == nil || r.head != first+1 || g.stride[first] == 0 || g.stride[r.head] == 0 {
		return false
	}
	return int(r.frames[r.head].size) <= space*g.stride[r.head]
}

// width bounds new records. Only a suffix already in quarantine may use
// spare slots. Authenticate each sender and re-check the grant before and
// after publication, including across a wider-than-allowed record.
func (r *desktopFixedReader) deliverReady(ctx context.Context, p *desktopSocketPacket, udp *net.UDPConn, packets [][]byte, sizes []int, sink *desktopNaiveSink, width int) (int, error) {
	s := p.socket
	if ctx.Err() != nil || !p.connected || s.remote != r.peer || s.packet != udp {
		r.erase()
		return 0, net.ErrClosed
	}
	if err := s.beginGrantedIO(r.peer); err != nil {
		r.erase()
		return 0, err
	}
	defer s.io.Done()
	if r.fallback {
		return 0, errDesktopFixedUnsupported
	}
	var eligible [desktopFetchLimit][]byte
	for left := DesktopSocketPeerLimit; left > 0; {
		if r.head < r.end {
			if err := r.checkReadDeadline(s); err != nil {
				return 0, err
			}
		} else if e := r.fill(r.readWidth(left, width)); e != nil {
			// A bad length or an interrupted read has no trusted prefix.
			r.wipe()
			if e == errDesktopFixedUnsupported {
				if left != DesktopSocketPeerLimit {
					return 0, os.NewSyscallError("recvmmsg", r.errno)
				}
				r.fallback = true
			}
			return 0, s.packetReadError(e)
		}
		count := 0
		bytesReady := 0
		first := r.head
		for r.head < r.end && count < len(eligible) && left > 0 {
			if (sink == nil && count >= len(packets)) || (count >= width && (r.gro == nil || r.gro.offset == 0)) {
				break
			}
			// Finish the current GRO record. For the physical tunnel,
			// also keep its already received partner in this handoff if
			// the whole second record fits. No extra read or wait here.
			if width > desktopKernelReadWidth && r.targetBytes > 0 && bytesReady >= r.targetBytes &&
				(r.gro == nil || r.gro.offset == 0) {
				if width != desktopFetchLimit || !r.readyGROPair(first, min(len(packets)-count, left)) {
					break
				}
			}
			left--
			peer, packet := r.take()
			if peer != r.peer {
				r.resetBurst()
				clear(packet)
				continue
			}
			// This record is still private. Inspect every sender but
			// recheck the grant here only when entering socket control.
			// The complete same-peer group has an authorization barrier
			// immediately before handoff, including after any callback.
			if ctx.Err() != nil || (p.pressure != nil && p.countdown == 0 && !s.allowed(r.peer)) {
				r.erase()
				return 0, net.ErrClosed
			}
			p.samplePressure()
			eligible[count] = packet
			bytesReady += len(packet)
			count++
		}
		if count == 0 {
			r.erase()
			if ctx.Err() != nil || !s.allowed(r.peer) {
				return 0, net.ErrClosed
			}
			continue
		}
		// Finish all ownership checks before writing to consumer memory.
		// A cancelled reader cannot publish a partial group.
		if ctx.Err() != nil || !s.allowed(r.peer) {
			r.erase()
			return 0, net.ErrClosed
		}
		if sink != nil {
			err := sink.write(eligible[:count])
			for _, b := range eligible[:count] {
				clear(b)
			}
			if err != nil {
				r.erase()
				return 0, err
			}
			if r.head == r.end {
				r.head, r.end = 0, 0
			}
			return count, nil
		}
		for i, data := range eligible[:count] {
			sizes[i] = copy(packets[i], data)
			clear(data)
		}
		if r.head == r.end {
			r.head, r.end = 0, 0
		}
		if ctx.Err() != nil || !s.allowed(r.peer) {
			for i := range count {
				clear(packets[i][:sizes[i]])
				sizes[i] = 0
			}
			return 0, net.ErrClosed
		}
		return count, nil
	}
	return 0, errors.New("desktop physical socket rejected ungranted UDP peers")
}

// A QUIC reader asks for one packet at a time. Collect only records that
// are already readable, and keep every record quarantined until its own
// read, peer, live authorization and deadline checks have passed.
func (policy *DesktopLinuxSocketPolicy) prepareProxyReads(p *desktopSocketPacket, raw syscall.RawConn) {
	if policy == nil || p == nil || !p.connected || p.socket == nil || raw == nil {
		return
	}
	s, o := p.socket, &policy.options
	target := s.remote
	if !o.UnwrappedTunnelUDP || !o.BufferTunnelUDP || o.HostProtectionOff ||
		o.PhysicalBatchPeer.IsValid() || !target.IsValid() || target != o.PressurePeer || target != o.ProxyBatchPeer ||
		target.Port() == 0 || target.Port() == 53 || target.Port() == 853 || !target.Addr().IsGlobalUnicast() ||
		target.Addr().Is4In6() || target.Addr().Zone() != "" || s.network != "udp" ||
		s.parent != nil || s.scopedPolicy != nil || s.applicationCurrent != nil || s.ctx == nil || s.ctx.Err() != nil ||
		s.broker == nil || s.broker.policy != policy || s.broker.source != policy ||
		s.binding.Owner != policy.owner || s.broker.owner != policy.owner || s.broker.capture != policy.capture {
		return
	}
	udp, ok := s.packet.(*net.UDPConn)
	if !ok || udp == nil || udp.RemoteAddr() != nil || !s.allowed(target) {
		return
	}
	local, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || local.AddrPort() != s.local || s.local.Addr() != s.binding.LocalAddress ||
		s.local.Port() == 0 || s.local.Addr().Is4() != target.Addr().Is4() {
		return
	}
	s.mu.Lock()
	single := !s.closing && len(s.peers) == 1 && s.peers[target] != nil
	s.mu.Unlock()
	if !single {
		return
	}
	p.installFixedReader(raw, target)
}

// Called before the socket is published or while holding readMu.
func (p *desktopSocketPacket) installFixedReader(raw syscall.RawConn, target netip.AddrPort) *desktopFixedReader {
	r := &desktopFixedReader{raw: raw, peer: target}
	if policy, ok := p.socket.broker.policy.(*DesktopLinuxSocketPolicy); ok && policy != nil && p.socket.remote == target && p.socket.broker.source == policy {
		r.targetBytes = policy.options.receiveTarget(target)
	}
	r.receive = r.poll
	r.enableGRO()
	p.ready = r
	context.AfterFunc(p.socket.ctx, func() {
		p.readMu.Lock()
		if p.ready != nil {
			p.ready.erase()
			p.ready = nil
		}
		p.readMu.Unlock()
	})
	return r
}

// Called under the original socket read lock and I/O lease. A deadline
// may expire while an earlier packet is being consumed. Leave the next
// packet for a renewed deadline just as the kernel queue would do.
func (r *desktopFixedReader) next(p *desktopSocketPacket, dst []byte) (int, netip.AddrPort, error) {
	s := p.socket
	var none netip.AddrPort
	for left := DesktopSocketPeerLimit; left > 0; left-- {
		// readFrom has just claimed this exact peer for the first read.
		// Recheck after a discard and before releasing each quarantined record.
		if !p.connected || s.remote != r.peer || (left != DesktopSocketPeerLimit && !s.allowed(r.peer)) {
			r.erase()
			return 0, none, net.ErrClosed
		}
		if r.head == r.end {
			if err := r.fill(r.readWidth(left, desktopFixedWidth)); err != nil {
				r.wipe()
				if err == errDesktopFixedUnsupported && left != DesktopSocketPeerLimit {
					return 0, none, os.NewSyscallError("recvmmsg", r.errno)
				}
				return 0, none, s.packetReadError(err)
			}
		}
		if e := r.checkReadDeadline(s); e != nil {
			return 0, none, e
		}
		peer, data := r.take()
		if peer != r.peer {
			r.resetBurst()
			clear(data)
			continue
		}
		if p.pressure != nil && p.countdown == 0 && !s.allowed(peer) {
			r.erase()
			return 0, none, net.ErrClosed
		}
		p.samplePressure()
		if !s.allowed(peer) {
			r.erase()
			return 0, none, net.ErrClosed
		}
		n := copy(dst, data)
		clear(data)
		if r.head == r.end {
			r.head, r.end = 0, 0
		}
		return n, peer, nil
	}
	r.erase()
	return 0, none, errors.New("desktop physical socket rejected ungranted UDP peers")
}

// RouterVPNFixedWriter retains the protected socket and cancellation
// context. The caller already owns each complete encrypted datagram.
// Only a successful capability check on this socket can enable GSO.
// No default segment size is installed. The ordinary sender still owns
// grant checks, reservations, short writes, and unsupported-kernel fallback.
func (p *desktopSocketPacket) enableWireSegments(raw syscall.RawConn) {
	if p.room == nil || raw == nil {
		return
	}
	var supported bool
	err := raw.Control(func(fd uintptr) {
		segment, e := unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT)
		supported = e == nil && segment == 0
	})
	if err == nil && supported {
		p.room.segment.Store(true)
	}
}

// Linux can segment a ready vector of independent wire datagrams even
// when the outer owner has its own receive policy. Only a raw SS root
// bound to a packet exit gets both PeerOnlyBuffer and PhysicalBatchPeer.
// The size of its authenticated read set and its buffer grants stay put.
func (o *DesktopLinuxSocketOptions) fixedSegmentation(peer netip.AddrPort) bool {
	if o.receiveTarget(peer) > 0 {
		return true
	}
	return o.PeerOnlyBuffer && o.UnwrappedTunnelUDP && o.BufferTunnelUDP && !o.HostProtectionOff &&
		!o.NativePacketTunnel && !o.NativeQUICSocket && !o.NaiveH3UDP && !o.PeakDirectUDP &&
		!o.AWGFastUDP && !o.AWGStrongUDP && !o.PQWireGuardUDP && !o.AWGPQPressure &&
		!o.ProxyBatchPeer.IsValid() && !o.BurstDataPeer.IsValid() &&
		o.PressurePeer == peer && o.PhysicalBatchPeer == peer &&
		peer.IsValid() && peer.Addr().IsGlobalUnicast() && !peer.Addr().Is4In6() && peer.Addr().Zone() == "" &&
		peer.Port() != 0 && peer.Port() != 53 && peer.Port() != 853
}

// Only already available packets to the same peer may share a kernel
// submission. UDP_SEGMENT preserves all wire lengths, including a short tail.
func (c *desktopConnectedPacket) RouterVPNFixedWriter(ctx context.Context, exact net.Conn, target netip.AddrPort) func([][]byte, int) error {
	raw, udp := c.fixedSocket(ctx, exact, target)
	if udp == nil {
		return nil
	}
	// The endpoint or its adjacent raw SS writer owns this bind. Ordinary
	// proxies and the local Naive relay do not request a fixed writer.
	p := c.packet
	if policy, ok := p.socket.broker.policy.(*DesktopLinuxSocketPolicy); ok && p.room != nil && policy.options.fixedSegmentation(target) {
		p.enableWireSegments(raw)
	}
	return func(packets [][]byte, offset int) error {
		p := c.packet
		if ctx.Err() != nil || p.socket.packet != udp || p.socket.remote != target || !p.connected {
			return net.ErrClosed
		}
		if len(packets) > desktopKernelReadWidth {
			policy, ok := p.socket.broker.policy.(*DesktopLinuxSocketPolicy)
			if !ok || policy == nil || p.socket.broker.source != policy || policy.options.receiveTarget(target) == 0 {
				return io.ErrShortBuffer
			}
		}
		return p.sendPhysical(ctx, raw, target, packets, offset, desktopSendMMsg)
	}
}

var errDesktopSplitSend = errors.New("protected UDP batch needs separate messages")

// The bind reserves a larger inbound vector. If the device uses that
// capacity for an outgoing group, verify the entire shape before sending
// any prefix and retain the existing send pressure and grant checks.
func (p *desktopSocketPacket) sendPhysical(ctx context.Context, raw syscall.RawConn, peer netip.AddrPort, packets [][]byte, offset int, send desktopSendCall) error {
	if len(packets) > desktopKernelReadWidth {
		if len(packets) > desktopFetchLimit || offset < 0 {
			return io.ErrShortBuffer
		}
		// One native GSO submission is atomic. Restore the original
		// physical bind's scatter list without increasing the number of
		// kernel messages, adding a wait or changing the per-peer budget.
		whole := p.room != nil && p.room.segment.Load()
		stride, total := len(packets[0])-offset, 0
		for i, b := range packets {
			n := len(b) - offset
			if n <= 0 || n > 65507 {
				return io.ErrShortBuffer
			}
			total += n
			whole = whole && (n == stride || (i == len(packets)-1 && n < stride))
		}
		if whole && total <= 65507 {
			if err := p.sendFixed(ctx, raw, peer, packets, offset, send); err != errDesktopSplitSend {
				return err
			}
		}
		for len(packets) > desktopKernelReadWidth {
			// Leave at least two records for the final vector.
			n := min(desktopKernelReadWidth, len(packets)-2)
			if err := p.sendFixed(ctx, raw, peer, packets[:n], offset, send); err != nil {
				return err
			}
			packets = packets[n:]
		}
	}
	return p.sendFixed(ctx, raw, peer, packets, offset, send)
}

type desktopSendCall func(uintptr, []desktopFixedMessage) (int, syscall.Errno)

func desktopSendMMsg(fd uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
	n, _, errno := unix.Syscall6(unix.SYS_SENDMMSG, fd, uintptr(unsafe.Pointer(&m[0])), uintptr(len(m)), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL, 0, 0)
	return int(n), errno
}

// The poller calls the same method again on EAGAIN. One exclusive vector
// holds the syscall, address and callback state through that retry. Clear
// every reference before another connection can acquire the vector.
type desktopWriteVector struct {
	control [desktopKernelReadWidth / 2]struct {
		header unix.Cmsghdr
		stride uint16
		_      [6]byte
	}
	frames            [desktopKernelReadWidth]desktopFixedMessage
	localBurst        []desktopFixedMessage
	vec               [desktopFetchLimit]unix.Iovec
	name              [unix.SizeofSockaddrInet6]byte
	ctx               context.Context
	socket            *desktopSocket
	peer              netip.AddrPort
	valid             func() bool
	send              desktopSendCall
	poll              func(uintptr) bool
	first, last, sent int
	errno             syscall.Errno
	denied            bool
}

var desktopWriteVectors = sync.Pool{New: func() any {
	w := new(desktopWriteVector)
	w.poll = w.trySend
	return w
}}

func (w *desktopWriteVector) release() {
	*w = desktopWriteVector{poll: w.poll}
	desktopWriteVectors.Put(w)
}
func (w *desktopWriteVector) current() bool {
	if w.valid != nil {
		return w.valid()
	}
	return w.ctx.Err() == nil && w.socket.allowed(w.peer)
}
func (w *desktopWriteVector) trySend(fd uintptr) bool {
	for {
		if !w.current() {
			w.denied = true
			return true
		}
		frames := w.frames[:]
		if w.localBurst != nil {
			frames = w.localBurst
		}
		w.sent, w.errno = w.send(fd, frames[w.first:w.last])
		// A concurrent cancellation can arrive during sendmmsg.
		// Do not wait for another writable edge on a retired grant.
		if w.errno == unix.EAGAIN && !w.current() {
			w.denied = true
			return true
		}
		if w.errno != unix.EINTR {
			return w.errno != unix.EAGAIN
		}
	}
}
func (w *desktopWriteVector) write(raw syscall.RawConn, first, last int) (int, syscall.Errno, error) {
	w.first, w.last, w.sent, w.errno, w.denied = first, last, 0, 0, false
	if err := raw.Write(w.poll); err != nil {
		return 0, 0, err
	}
	if w.denied || !w.current() {
		return 0, 0, net.ErrClosed
	}
	return w.sent, w.errno, nil
}

// Build the sendmmsg array from the first unsent datagram. A GSO
// message gathers equal-size records and at most one shorter final
// record. No data is copied or resliced outside the caller's payloads.
// Each message's Iovlen is the exact number of original datagrams.
func (w *desktopWriteVector) messages(first, last int, nameLen uint32, segment bool) int {
	count, controls := 0, 0
	for at := first; at < last; {
		stride := w.vec[at].Len
		end, total := at+1, stride
		if segment {
			for end < last {
				n := w.vec[end].Len
				if n > stride || total+n > 65507 {
					break
				}
				total += n
				end++
				if n != stride {
					break
				}
			}
		}
		// Only a single GSO message may use the longer scatter list.
		// A concurrent writer can disable segmentation during a wait.
		if last-first > desktopKernelReadWidth && end != last {
			return 0
		}
		h := unix.Msghdr{Name: &w.name[0], Namelen: nameLen, Iov: &w.vec[at], Iovlen: uint64(end - at)}
		if end > at+1 {
			control := &w.control[controls]
			controls++
			control.header.Level = unix.SOL_UDP
			control.header.Type = unix.UDP_SEGMENT
			control.header.SetLen(unix.CmsgLen(2))
			control.stride = uint16(stride)
			h.Control = (*byte)(unsafe.Pointer(control))
			h.SetControllen(unix.CmsgSpace(2))
		}
		w.frames[count] = desktopFixedMessage{header: h}
		count++
		at = end
	}
	return count
}

// A successful prefix belongs to the kernel even if a later write fails.
// Resume only from the first unsent record, checking the live grant again
// after a write wait, a partial send or cancellation.
func (p *desktopSocketPacket) sendFixed(ctx context.Context, raw syscall.RawConn, peer netip.AddrPort, packets [][]byte, offset int, send desktopSendCall) error {
	if len(packets) < 2 || len(packets) > desktopFetchLimit || offset < 0 || !peer.IsValid() || peer.Port() == 0 || peer.Addr().Zone() != "" || peer.Addr().Is4In6() {
		return errors.New("invalid protected UDP vector")
	}
	v := desktopWriteVectors.Get().(*desktopWriteVector)
	defer v.release()
	frames, iov, name := &v.frames, &v.vec, &v.name
	v.ctx, v.socket, v.peer, v.send = ctx, p.socket, peer, send
	largest := 0
	size := uint32(unix.SizeofSockaddrInet6)
	if peer.Addr().Is4() {
		binary.NativeEndian.PutUint16(name[:2], unix.AF_INET)
		size = unix.SizeofSockaddrInet4
		addr := peer.Addr().As4()
		copy(name[4:8], addr[:])
	} else {
		binary.NativeEndian.PutUint16(name[:2], unix.AF_INET6)
		addr := peer.Addr().As16()
		copy(name[8:24], addr[:])
	}
	binary.BigEndian.PutUint16(name[2:4], peer.Port())
	for i, b := range packets {
		if len(b) <= offset || len(b)-offset > 65507 {
			return errors.New("invalid protected UDP record")
		}
		largest = max(largest, len(b)-offset)
		iov[i] = unix.Iovec{Base: &b[offset], Len: uint64(len(b) - offset)}
	}
	s := p.socket
	if !p.connected || s.remote != peer || ctx.Err() != nil {
		return net.ErrClosed
	}
	if err := p.beginSend(peer); err != nil {
		return err
	}
	defer s.io.Done()
	reserved := false
	if p.room != nil {
		reserved = p.room.reserve(len(packets), largest)
		defer p.room.finish()
	}
	pos := 0
	for pos < len(packets) {
		if !v.current() {
			return net.ErrClosed
		}
		if p.waitWritable != nil && !reserved {
			if err := p.waitWritable(); err != nil {
				return err
			}
		}
		segment := p.room != nil && p.room.segment.Load()
		messages := v.messages(pos, len(packets), size, segment)
		if messages == 0 {
			// No message was submitted. Release the reservation and return
			// to the existing bounded writer, which rechecks every grant.
			return errDesktopSplitSend
		}
		sent, errno, err := v.write(raw, 0, messages)
		runtime.KeepAlive(packets)
		if err != nil {
			return err
		}
		reserved = false
		if errno != 0 {
			if sent <= 0 && segment && frames[0].header.Iovlen > 1 &&
				(errno == unix.EIO || errno == unix.EINVAL || errno == unix.EMSGSIZE || errno == unix.ENOPROTOOPT || errno == unix.EOPNOTSUPP) {
				// Nothing in this call was submitted. Recheck writability and
				// ownership and rebuild only the unsent suffix without GSO.
				p.room.segment.Store(false)
				continue
			}
			if pos == 0 && sent <= 0 && (errno == unix.ENOSYS || errno == unix.EOPNOTSUPP || errno == unix.EPERM) {
				// Unsupported kernel and no bytes submitted. Use the existing guard
				// for each record without changing the peer or creating a new socket.
				for _, b := range packets {
					if !v.current() {
						return net.ErrClosed
					}
					n, e := p.WriteTo(b[offset:], net.UDPAddrFromAddrPort(peer))
					if e != nil {
						return e
					}
					if n != len(b)-offset {
						return io.ErrShortWrite
					}
				}
				return nil
			}
			return os.NewSyscallError("sendmmsg", errno)
		}
		if sent < 1 || sent > messages {
			return io.ErrShortWrite
		}
		for _, frame := range frames[:sent] {
			n := int(frame.header.Iovlen)
			if n < 1 || n > len(packets)-pos {
				return io.ErrShortWrite
			}
			var expected uint32
			for _, b := range iov[pos : pos+n] {
				expected += uint32(b.Len)
			}
			if frame.size != expected {
				return io.ErrShortWrite
			}
			pos += n
		}
	}
	return nil
}

func (c *desktopConnectedPacket) quicPhysicalOwner(exact net.Conn) (*net.UDPConn, *desktopFixedReader) {
	if c == nil || exact != c || c.remote == nil || c.packet == nil || !c.packet.connected || c.packet.socket == nil {
		return nil, nil
	}
	p := c.packet
	s := p.socket
	peer := s.remote
	if c.remote.Port != int(peer.Port()) || c.remote.AddrPort() != peer || s.network != "udp" || s.parent != nil ||
		s.scopedPolicy != nil || s.applicationCurrent != nil || s.broker == nil || s.ctx == nil || s.ctx.Err() != nil {
		return nil, nil
	}
	policy, ok := s.broker.policy.(*DesktopLinuxSocketPolicy)
	if !ok || policy == nil || s.broker.source != policy || s.broker.owner != policy.owner || s.binding.Owner != policy.owner ||
		s.broker.capture != policy.capture || policy.options.nativeSocketRequest(peer) != nativeQUICBufferRequest {
		return nil, nil
	}
	up, ok := s.packet.(*net.UDPConn)
	if !ok || up == nil || up.RemoteAddr() != nil || !s.allowed(peer) {
		return nil, nil
	}
	p.readMu.Lock()
	reader, _ := p.ready.(*desktopFixedReader)
	ready := reader != nil && reader.peer == peer
	p.readMu.Unlock()
	if !ready {
		return nil, nil
	}
	s.mu.Lock()
	single := !s.closing && len(s.peers) == 1 && s.peers[peer] != nil
	s.mu.Unlock()
	if !single {
		return nil, nil
	}
	local, ok := up.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || local.AddrPort() != s.local || s.local.Port() == 0 || s.local.Addr() != s.binding.LocalAddress || s.local.Addr().Is4() != peer.Addr().Is4() {
		return nil, nil
	}
	return up, reader
}

// The normal fetch budget still governs how many independent kernel
// records may be read. Give only this exact fixed QUIC owner enough space
// for the already-read suffix of a Linux UDP GRO record.
func (c *desktopConnectedPacket) RouterVPNQUICReadSlots(exact net.Conn) int {
	_, r := c.quicPhysicalOwner(exact)
	if r == nil || r.gro == nil || r.targetBytes == 0 {
		return desktopKernelReadWidth
	}
	return desktopFetchLimit
}

// RouterVPNQUICReadBatch lends only the fixed peer operation to the
// connected Linux transport. No descriptor, address choice or alternate
// read path leaves the broker. The second function checks any ready
// suffix before the listener hands another packet to its decoder.
func (c *desktopConnectedPacket) RouterVPNQUICReadBatch(exact net.Conn) (func([][]byte, []int) (int, error), func() error) {
	up, reader := c.quicPhysicalOwner(exact)
	if up == nil || reader.gro == nil {
		return nil, nil
	}
	limit := desktopKernelReadWidth
	if reader.targetBytes > 0 {
		limit = desktopFetchLimit
	}
	p := c.packet
	s := p.socket
	peer := s.remote
	live := func() error {
		if s.ctx.Err() != nil || !p.connected || s.remote != peer || s.packet != up || !s.allowed(peer) {
			return net.ErrClosed
		}
		return reader.checkReadDeadline(s)
	}
	read := func(packets [][]byte, sizes []int) (int, error) {
		if len(packets) < 1 || len(packets) > limit || len(sizes) < len(packets) {
			return 0, io.ErrShortBuffer
		}
		// QUIC keeps a separate buffer for each wire record, including its
		// transform overhead. Oversized datagrams follow the same truncation
		// rule as Read on this exact connection.
		for _, slot := range packets {
			if len(slot) < 1200 || len(slot) > 65535 {
				return 0, io.ErrShortBuffer
			}
		}
		p.readMu.Lock()
		defer p.readMu.Unlock()
		if p.ready != reader {
			return 0, net.ErrClosed
		}
		return reader.deliverReady(s.ctx, p, up, packets, sizes, nil, min(desktopKernelReadWidth, len(packets)))
	}
	return read, live
}

// RouterVPNQUICPathMTU restores the native QUIC socket's no-fragment
// probe behavior without giving its caller the network descriptor. The
// second result distinguishes another transport from a failed setup.
func (c *desktopConnectedPacket) RouterVPNQUICPathMTU(exact net.Conn) (supported, owned bool) {
	up, _ := c.quicPhysicalOwner(exact)
	if up == nil {
		return false, false
	}
	s := c.packet.socket
	peer := s.remote
	if err := s.beginGrantedIO(peer); err != nil {
		return false, true
	}
	defer s.io.Done()
	raw, err := up.SyscallConn()
	if err != nil {
		return false, true
	}
	level, option := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER
	if peer.Addr().Is6() {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER
	}
	err = raw.Control(func(fd uintptr) {
		mode, e := unix.GetsockoptInt(int(fd), level, option)
		if e != nil {
			return
		}
		// Only upgrade the kernel default. Retain an explicitly chosen
		// discovery mode and never assume that setsockopt succeeded.
		if mode == unix.IP_PMTUDISC_WANT {
			if unix.SetsockoptInt(int(fd), level, option, unix.IP_PMTUDISC_PROBE) != nil {
				return
			}
			mode, e = unix.GetsockoptInt(int(fd), level, option)
		}
		supported = e == nil && (mode == unix.IP_PMTUDISC_PROBE || mode == unix.IP_PMTUDISC_DO)
	})
	return err == nil && supported && s.ctx.Err() == nil && s.allowed(peer), true
}

// RouterVPNQUICSegments lets the connected QUIC adapter submit an already
// encoded group to this peer. The transport gets neither a raw descriptor
// nor an address argument. Only the existing physical Hysteria2 socket
// qualifies, including the same UDP carrier used in a layered graph.
func (c *desktopConnectedPacket) RouterVPNQUICSegments(exact net.Conn) func([]byte, uint16) (int, error) {
	up, _ := c.quicPhysicalOwner(exact)
	if up == nil {
		return nil
	}
	p := c.packet
	s := p.socket
	peer := s.remote
	if disabled, _ := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GSO")); disabled {
		return nil
	}
	raw, err := up.SyscallConn()
	if err != nil {
		return nil
	}
	var enabled bool
	if raw.Control(func(fd uintptr) {
		size, e := unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_SEGMENT)
		enabled = e == nil && size == 0
	}) != nil || !enabled {
		return nil
	}
	return func(wire []byte, stride uint16) (int, error) {
		if stride == 0 || len(wire) == 0 || len(wire) > 65507 || len(wire) > 64*int(stride) {
			return 0, os.ErrInvalid
		}
		if s.ctx.Err() != nil || !p.connected || s.remote != peer || s.packet != up || !s.allowed(peer) {
			return 0, net.ErrClosed
		}
		if len(wire) <= int(stride) {
			return p.WriteTo(wire, net.UDPAddrFromAddrPort(peer))
		}
		if err := p.beginSend(peer); err != nil {
			return 0, err
		}
		defer s.io.Done()
		count := (len(wire)-1)/int(stride) + 1
		reserved := false
		if p.room != nil {
			reserved = p.room.reserve(count, int(stride))
			defer p.room.finish()
		}
		if p.waitWritable != nil && !reserved {
			if err := p.waitWritable(); err != nil {
				return 0, err
			}
		}
		if s.ctx.Err() != nil || !s.allowed(peer) {
			return 0, net.ErrClosed
		}
		// Each mask header is part of its own wire segment. One sendmsg is
		// atomic. The standard QUIC sender owns fallback on unsupported GSO.
		var control [3]uint64
		bytes := unsafe.Slice((*byte)(unsafe.Pointer(&control[0])), unix.CmsgSpace(2))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&control[0]))
		h.Level = unix.SOL_UDP
		h.Type = unix.UDP_SEGMENT
		h.SetLen(unix.CmsgLen(2))
		binary.NativeEndian.PutUint16(bytes[unix.CmsgLen(0):], stride)
		n, _, err := up.WriteMsgUDPAddrPort(wire, bytes, peer)
		if s.ctx.Err() != nil || !s.allowed(peer) {
			return max(n, 0), net.ErrClosed
		}
		if n > 0 && n != len(wire) {
			return n, io.ErrShortWrite
		}
		if err == nil && n != len(wire) {
			return 0, io.ErrShortWrite
		}
		return max(n, 0), err
	}
}
