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
		var sizes [desktopFixedWidth]int
		var packets [desktopFixedWidth][]byte
		for i := range packets {
			packets[i] = make([]byte, 65535)
		}
		live := func() bool { return ctx.Err() == nil && s.ctx.Err() == nil && s.allowed(r.peer) }
		scalar := false
		for {
			n := 0
			var e error
			if !scalar {
				p.readMu.Lock()
				if p.ready != r || ctx.Err() != nil {
					p.readMu.Unlock()
					return net.ErrClosed
				}
				n, e = r.read(ctx, p, socket, packets[:], sizes[:])
				p.readMu.Unlock()
				scalar = e == errDesktopFixedUnsupported
			}
			if scalar {
				// recvmmsg failed before consuming data. Preserve the existing
				// per-packet grant path and deadline on kernels without this call.
				sizes[0], e = c.Read(packets[0])
				n = 1
			}
			if e != nil {
				return e
			}
			if n < 1 || n > desktopFixedWidth {
				return io.ErrUnexpectedEOF
			}
			err := sendNaiveReady(raw, pipe, packets[:n], sizes[:n], live, desktopSendMMsg)
			for i := range n {
				clear(packets[i][:sizes[i]])
			}
			if err != nil {
				return err
			}
		}
	}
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
	if len(packets) < 1 || len(packets) > desktopFixedWidth || len(sizes) != len(packets) {
		return io.ErrShortBuffer
	}
	var frames [desktopFixedWidth]desktopFixedMessage
	var vec [desktopFixedWidth]unix.Iovec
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
		var sent int
		var errno syscall.Errno
		denied := false
		err := raw.Write(func(fd uintptr) bool {
			for {
				if !live() {
					denied = true
					return true
				}
				sent, errno = send(fd, frames[pos:len(packets)])
				if errno != unix.EINTR {
					return errno != unix.EAGAIN
				}
			}
		})
		runtime.KeepAlive(packets)
		if err != nil {
			return err
		}
		if denied || !live() {
			return net.ErrClosed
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
