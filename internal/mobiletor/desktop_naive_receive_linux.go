//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"context"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// RouterVPNNaiveReceive is a capability of the already authorized physical
// H3 connection. The engine still receives only its anonymous local socket,
// never the network descriptor. All other caller types use the original relay.
func (c *desktopConnectedPacket) RouterVPNNaiveReceive(ctx context.Context, exact net.Conn, local net.Conn) func() error {
	if ctx == nil || ctx.Err() != nil || c == nil || c != exact || c.remote == nil || c.packet == nil || !c.packet.connected {
		return nil
	}
	p := c.packet
	s := p.socket
	if s == nil || s.broker == nil || s.ctx == nil || s.ctx.Err() != nil || s.remote != c.remote.AddrPort() {
		return nil
	}
	policy, ok := s.broker.policy.(*DesktopLinuxSocketPolicy)
	if !ok || policy == nil || !policy.options.NaiveH3UDP || s.broker.source != policy || s.parent != nil || s.scopedPolicy != nil ||
		s.applicationCurrent != nil || policy.options.ProxyBatchPeer != s.remote || policy.options.PressurePeer != s.remote ||
		!policy.options.UnwrappedTunnelUDP || policy.options.HostProtectionOff || policy.options.PhysicalBatchPeer.IsValid() {
		return nil
	}
	socket, ok := s.packet.(*net.UDPConn)
	if !ok || socket == nil {
		return nil
	}
	p.readMu.Lock()
	r, _ := p.ready.(*desktopFixedReader) // Only prepareProxyReads can install this reader on a proxy.
	p.readMu.Unlock()
	if r == nil || r.peer != s.remote || !s.allowed(s.remote) {
		return nil
	}
	pipe, ok := local.(*net.UnixConn)
	if !ok || pipe == nil {
		return nil
	}
	raw, err := pipe.SyscallConn()
	if err != nil {
		return nil
	}
	valid := false
	if raw.Control(func(fd uintptr) {
		kind, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		owner, ec := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		valid = e == nil && ec == nil && anonymousNaiveEndpoint(fd, unix.SYS_GETSOCKNAME) && anonymousNaiveEndpoint(fd, unix.SYS_GETPEERNAME) &&
			kind == unix.SOCK_DGRAM && owner != nil && owner.Pid == int32(os.Getpid())
	}) != nil || !valid {
		return nil
	}
	return func() error {
		// The relay's normal cancellation closes both endpoints. Revoking a
		// grant must also wake a local writer waiting on a full socket pair.
		done := make(chan struct{})
		stop := context.AfterFunc(s.ctx, func() { defer close(done); _ = pipe.Close() })
		defer func() {
			if !stop() {
				<-done
			}
		}()
		live := func() bool { return ctx.Err() == nil && s.ctx.Err() == nil && s.allowed(r.peer) }
		sink := &desktopNaiveSink{raw: raw, pipe: pipe, live: live}
		for {
			p.readMu.Lock()
			if p.ready != r || ctx.Err() != nil {
				p.readMu.Unlock()
				return net.ErrClosed
			}
			_, e := r.deliver(ctx, p, socket, nil, nil, sink)
			p.readMu.Unlock()
			if e == errDesktopFixedUnsupported {
				break
			}
			if e != nil {
				return e
			}
		}
		// No record was consumed on an unsupported call. Keep the original
		// protected scalar read and use one full-size buffer only in this case.
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				clear(buf)
				return err
			}
			if !live() {
				clear(buf[:n])
				return net.ErrClosed
			}
			written, e := pipe.Write(buf[:n])
			clear(buf[:n])
			if e != nil {
				return e
			}
			if written != n {
				return io.ErrShortWrite
			}
		}
	}
}

type desktopNaiveSink struct {
	// Allocated only on the first kernel record wider than a normal
	// handoff. This single relay reader owns the headers between calls.
	extended *[desktopFetchLimit]desktopFixedMessage
	raw      syscall.RawConn
	pipe     *net.UnixConn
	live     func() bool
}

func (s *desktopNaiveSink) write(frames [][]byte) error {
	n := len(frames)
	if n > desktopFetchLimit {
		return io.ErrShortBuffer
	}
	var sizes [desktopFetchLimit]int
	for i := range n {
		sizes[i] = len(frames[i])
	}
	if n <= desktopKernelReadWidth {
		return sendNaiveReady(s.raw, s.pipe, frames, sizes[:n], s.live, desktopSendMMsg)
	}
	if s.extended == nil {
		s.extended = new([desktopFetchLimit]desktopFixedMessage)
	}
	return sendNaiveGroup(s.raw, s.pipe, frames, sizes[:n], s.live, desktopSendMMsg, s.extended)
}

// Linux renders both an unnamed socket and an abstract empty name
// as "@". A socketpair address consists of the family only.
func anonymousNaiveEndpoint(fd, op uintptr) bool {
	var addr unix.RawSockaddrUnix
	size := uint32(unix.SizeofSockaddrUnix)
	_, _, e := unix.Syscall(op, fd, uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&size)))
	return e == 0 && addr.Family == unix.AF_UNIX && size == uint32(unsafe.Offsetof(addr.Path))
}

// A short send transfers a prefix. Retry only its unsent suffix, preserving
// empty datagrams, wire order, cancellation and the original peer grant.
func sendNaiveReady(raw syscall.RawConn, pipe net.Conn, packets [][]byte, sizes []int, live func() bool, send desktopSendCall) error {
	return sendNaiveGroup(raw, pipe, packets, sizes, live, send, nil)
}

func sendNaiveGroup(raw syscall.RawConn, pipe net.Conn, packets [][]byte, sizes []int, live func() bool, send desktopSendCall, extended *[desktopFetchLimit]desktopFixedMessage) error {
	limit := desktopKernelReadWidth
	if extended != nil {
		limit = len(extended)
	}
	if len(packets) < 1 || len(packets) > limit || len(sizes) != len(packets) {
		return io.ErrShortBuffer
	}
	v := desktopWriteVectors.Get().(*desktopWriteVector)
	defer v.release()
	v.valid, v.send = live, send
	frames, vec := v.frames[:], &v.vec
	if extended != nil {
		frames = extended[:len(packets)]
		v.localBurst = frames
		// Remove every pointer into the receive quarantine before
		// returning the vector to the pool, including on cancellation.
		defer clear(frames)
	}
	for i, b := range packets {
		n := sizes[i]
		if n < 0 || n > len(b) {
			return io.ErrShortBuffer
		}
		if n != 0 {
			vec[i] = unix.Iovec{Base: &b[0], Len: uint64(n)}
		}
		frames[i].header = unix.Msghdr{Iov: &vec[i], Iovlen: 1}
	}
	for pos := 0; pos < len(packets); {
		sent, errno, err := v.write(raw, pos, len(packets))
		runtime.KeepAlive(packets)
		if err != nil {
			return err
		}
		if errno != 0 {
			if sent <= 0 && (errno == unix.ENOSYS || errno == unix.EPERM || errno == unix.EOPNOTSUPP) {
				for i := pos; i < len(packets); i++ {
					if !live() {
						return net.ErrClosed
					}
					n, e := pipe.Write(packets[i][:sizes[i]])
					if e != nil {
						return e
					}
					if n != sizes[i] {
						return io.ErrShortWrite
					}
				}
				return nil
			}
			return os.NewSyscallError("sendmmsg", errno)
		}
		if sent < 1 || sent > len(packets)-pos {
			return io.ErrShortWrite
		}
		for j := pos; j < pos+sent; j++ {
			if int(frames[j].size) != sizes[j] {
				return io.ErrShortWrite
			}
		}
		pos += sent
	}
	return nil
}

// RouterVPNNaiveRelay binds both directions before launching either worker.
// Cronet retains only its local, credential-checked Unix datagram endpoint.
// Reuse the same approved peer and permission checks as physical tunnel
// writes, including a wake-up and recheck on every partial send.
func (c *desktopConnectedPacket) RouterVPNNaiveRelay(ctx context.Context, exact net.Conn, local net.Conn) (func() error, func() error) {
	receive := c.RouterVPNNaiveReceive(ctx, exact, local)
	if receive == nil {
		return nil, nil
	}
	pipe := local.(*net.UnixConn)
	rx, err := pipe.SyscallConn()
	if err != nil {
		return nil, nil
	}
	p := c.packet
	s := p.socket
	udp := s.packet.(*net.UDPConn)
	if udp.RemoteAddr() != nil {
		return nil, nil
	}
	tx, err := udp.SyscallConn()
	if err != nil {
		return nil, nil
	}
	peer := s.remote
	options := &s.broker.policy.(*DesktopLinuxSocketPolicy).options
	budget := options.receiveTarget(peer)
	// These are already complete QUIC datagrams from the verified Unix
	// relay. A browser socket has no native QUIC segment callback. Only
	// enable the same physical send path after confirming both endpoints.
	if budget > 0 && options.NaiveH3UDP && !options.NativeQUICSocket &&
		!options.NativePacketTunnel && !options.PeakDirectUDP && !options.PeerOnlyBuffer {
		p.enableWireSegments(tx)
	}
	return receive, func() error {
		// The Unix reader also has to wake when the owner is revoked while
		// the engine has nothing to send. Closing either endpoint is terminal.
		watch := func(parent context.Context) func() {
			done := make(chan struct{})
			stop := context.AfterFunc(parent, func() { defer close(done); _ = pipe.Close() })
			return func() {
				if !stop() {
					<-done
				}
			}
		}
		defer watch(s.ctx)()
		defer watch(ctx)()
		live := func() bool {
			return ctx.Err() == nil && s.ctx.Err() == nil && p.connected && s.packet == udp && s.remote == peer && s.allowed(peer)
		}
		// Linux only, no GRO on AF_UNIX. Every record remains separate.
		reader := &desktopFixedReader{raw: rx, targetBytes: budget}
		reader.receive = reader.poll
		defer reader.wipe()
		scalar := false
		for live() {
			if scalar {
				data := reader.wire[0][:]
				n, err := pipe.Read(data)
				if err != nil {
					return err
				}
				if !live() {
					return net.ErrClosed
				}
				if wrote, e := c.Write(data[:n]); e != nil {
					return e
				} else if wrote != n {
					return io.ErrShortWrite
				}
				clear(data[:n])
				continue
			}
			if err := reader.fill(reader.readWidth(desktopKernelReadWidth, desktopKernelReadWidth)); err != nil {
				if err == errDesktopFixedUnsupported {
					scalar = true
					continue
				}
				return err
			}
			if !live() {
				return net.ErrClosed
			}
			var frames [desktopKernelReadWidth][]byte
			vector := reader.end > 1
			for i := range reader.end {
				h := &reader.frames[i]
				if h.header.Flags&unix.MSG_CTRUNC != 0 || h.size > 65507 {
					return os.ErrInvalid
				}
				frames[i] = reader.record(i)[:h.size:h.size]
				if h.size == 0 {
					vector = false
				}
			}
			if vector {
				if e := p.sendFixed(ctx, tx, peer, frames[:reader.end], 0, desktopSendMMsg); e != nil {
					return e
				}
			} else {
				for _, frame := range frames[:reader.end] {
					if !live() {
						return net.ErrClosed
					}
					if n, e := c.Write(frame); e != nil {
						return e
					} else if n != len(frame) {
						return io.ErrShortWrite
					}
				}
			}
			// Forget every payload without resetting the measured receive
			// width. A sparse read resets it inside fill.
			for i := range reader.end {
				clear(frames[i])
				clear(reader.names[i][:])
			}
			reader.head, reader.end = 0, 0
		}
		return net.ErrClosed
	}
}
