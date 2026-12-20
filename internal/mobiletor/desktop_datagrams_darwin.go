//go:build darwin && !ios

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
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// DarwinDatagramDrain keeps one UDP reader and leaves all writes, cancellation,
// deadlines and descriptor ownership with the socket. A nonblocking suffix
// drains only records already waiting when a receive completes. It never
// waits to form a batch or exposes a descriptor to the tunnel.
func DarwinDatagramDrain(ctx context.Context, udp *net.UDPConn, peer netip.AddrPort, current func() bool) func([][]byte, []int) (int, error) {
	if ctx == nil || ctx.Err() != nil || udp == nil || !peer.IsValid() || peer.Port() == 0 || peer.Addr().Zone() != "" || current == nil || !current() {
		return nil
	}
	if addr, ok := udp.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
		a := addr.AddrPort()
		if netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) != peer {
			return nil
		}
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return nil
	}
	const slots = 4
	var locker sync.Mutex
	// Never expose a packet to the protocol until its source and the
	// captured grant have both been rechecked. The private buffers also
	// let us clear short, oversized and foreign datagrams on every exit.
	var buffers [slots][]byte
	var vector darwinMessageVector
	var pending error
	return func(packets [][]byte, sizes []int) (count int, failure error) {
		if len(packets) == 0 || len(packets) > slots || len(sizes) < len(packets) {
			return 0, io.ErrShortBuffer
		}
		locker.Lock()
		defer locker.Unlock()
		if ctx.Err() != nil || !current() {
			return 0, net.ErrClosed
		}
		if pending != nil {
			e := pending
			pending = nil
			return 0, e
		}
		var lengths [slots]int
		defer func() {
			for i := 0; i < count; i++ {
				clear(buffers[i][:lengths[i]])
			}
		}()
		// The vector path never consumes a suffix beyond the capacity
		// of a caller. Smaller scalar reads retain their prefix semantics.
		batch := len(packets) > 1 && !vector.disabled
		for _, packet := range packets {
			batch = batch && len(packet) >= 65535
		}
		used := 0
		// Keep the amount of work in one callback bounded, even for a
		// flood of unrelated datagrams on an unconnected broker socket.
		var receiveErr error
		invalid := 0
		pollErr := raw.Read(func(fd uintptr) bool {
			for batch {
				n, foreign, err := vector.receive(fd, len(packets), peer, &buffers, &lengths)
				invalid += foreign
				if vector.disabled {
					batch = false
					break
				}
				if err == syscall.EINTR {
					continue
				}
				if err == syscall.EAGAIN {
					return false
				}
				if err != nil {
					receiveErr = err
					return true
				}
				used = n
				if invalid >= DesktopSocketPeerLimit {
					receiveErr = errors.New("unexpected desktop UDP peer")
					return true
				}
				// recvmsg_x may return only the first source on a
				// protected broker socket. Drain the ready suffix in
				// the same nonblocking callback. Never wait for it.
				if used > 0 {
					break
				}
			}
			for used < len(packets) {
				if buffers[used] == nil {
					buffers[used] = make([]byte, 65535)
				}
				scratch := buffers[used]
				n, from, e := syscall.Recvfrom(int(fd), scratch, syscall.MSG_DONTWAIT)
				switch e {
				case syscall.EAGAIN:
					return used != 0
				case syscall.EINTR:
					if used != 0 {
						return true
					}
					continue
				case nil:
				default:
					clear(scratch)
					receiveErr = e
					return true
				}
				if n < 0 || n > len(scratch) {
					clear(scratch)
					receiveErr = errors.New("invalid Darwin datagram size")
					return true
				}
				var remote netip.AddrPort
				switch v := from.(type) {
				case *syscall.SockaddrInet4:
					remote = netip.AddrPortFrom(netip.AddrFrom4(v.Addr), uint16(v.Port))
				case *syscall.SockaddrInet6:
					if v.ZoneId == 0 {
						remote = netip.AddrPortFrom(netip.AddrFrom16(v.Addr).Unmap(), uint16(v.Port))
					}
				}
				if remote != peer {
					clear(scratch[:n])
					invalid++
					if invalid >= DesktopSocketPeerLimit {
						receiveErr = errors.New("unexpected desktop UDP peer")
						return true
					}
					continue
				}
				if len(packets[used]) < n {
					clear(scratch[:n])
					receiveErr = io.ErrShortBuffer
					return true
				}
				lengths[used] = n
				used++
			}
			return true
		})
		admitted := ctx.Err() == nil && current()
		if pollErr != nil || !admitted {
			for i := 0; i < used; i++ {
				clear(buffers[i][:lengths[i]])
			}
			if !admitted {
				return 0, net.ErrClosed
			}
			return 0, pollErr
		}
		if used == 0 {
			if receiveErr == nil {
				receiveErr = io.ErrNoProgress
			}
			return 0, receiveErr
		}
		pending = receiveErr
		for i := 0; i < used; i++ {
			sizes[i] = copy(packets[i], buffers[i][:lengths[i]])
		}
		return used, nil
	}
}

// RouterVPNFixedDatagrams is offered only by the protected physical UDP
// owner. Forwarded packets, application sockets, SOCKS UDP relays and
// transport wrappers retain their original read path.
func (c *desktopConnectedPacket) RouterVPNFixedDatagrams(ctx context.Context, exact net.Conn, target netip.AddrPort) func([][]byte, []int) (int, error) {
	if c == nil || exact != c || c.packet == nil || c.packet.socket == nil || !c.packet.connected {
		return nil
	}
	p, s := c.packet, c.packet.socket
	if target != s.remote || s.parent != nil || s.applicationCurrent != nil || p.pressure != nil {
		return nil
	}
	udp, ok := s.packet.(*net.UDPConn)
	if !ok {
		return nil
	}
	read := DarwinDatagramDrain(ctx, udp, target, func() bool { return s.allowed(target) })
	if read == nil {
		return nil
	}
	return func(packets [][]byte, sizes []int) (int, error) {
		p.readMu.Lock()
		defer p.readMu.Unlock()
		if err := s.beginIO(); err != nil {
			return 0, err
		}
		defer s.io.Done()
		return read(packets, sizes)
	}
}

// recvmsg_x uses a Darwin msghdr followed by an unsigned 64-bit length.
// Keep every pointer in the socket owner's private state and present one
// complete UDP payload per slot. No other goroutine may use this vector.
type darwinMessage struct {
	unix.Msghdr
	length uint64
}

type darwinMessageVector struct {
	names    [4]unix.RawSockaddrAny
	vec      [4]unix.Iovec
	headers  [4]darwinMessage
	disabled bool
}

func darwinMessagePeer(m *unix.Msghdr, a *unix.RawSockaddrAny) netip.AddrPort {
	switch a.Addr.Family {
	case unix.AF_INET:
		if m.Namelen == unix.SizeofSockaddrInet4 && a.Addr.Len == unix.SizeofSockaddrInet4 {
			x := (*unix.RawSockaddrInet4)(unsafe.Pointer(a))
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&x.Port))[:])
			return netip.AddrPortFrom(netip.AddrFrom4(x.Addr), port)
		}
	case unix.AF_INET6:
		if m.Namelen == unix.SizeofSockaddrInet6 && a.Addr.Len == unix.SizeofSockaddrInet6 {
			x := (*unix.RawSockaddrInet6)(unsafe.Pointer(a))
			if x.Scope_id == 0 {
				port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&x.Port))[:])
				return netip.AddrPortFrom(netip.AddrFrom16(x.Addr).Unmap(), port)
			}
		}
	}
	return netip.AddrPort{}
}

// Called with the sole receive lock held. An unsupported call falls back
// only when the kernel has consumed nothing. Never retry a partial read.
func (v *darwinMessageVector) receive(fd uintptr, count int, peer netip.AddrPort, buffers *[4][]byte, lengths *[4]int) (good, foreign int, err error) {
	for i := 0; i < count; i++ {
		if buffers[i] == nil {
			buffers[i] = make([]byte, 65535)
		}
		v.names[i] = unix.RawSockaddrAny{}
		v.vec[i] = unix.Iovec{Base: &buffers[i][0], Len: uint64(len(buffers[i]))}
		v.headers[i] = darwinMessage{Msghdr: unix.Msghdr{Name: (*byte)(unsafe.Pointer(&v.names[i])), Namelen: unix.SizeofSockaddrAny, Iov: &v.vec[i], Iovlen: 1}}
	}
	n, _, e := unix.Syscall6(unix.SYS_RECVMSG_X, fd, uintptr(unsafe.Pointer(&v.headers[0])), uintptr(count), unix.MSG_DONTWAIT, 0, 0)
	runtime.KeepAlive(v)
	if e != 0 {
		switch e {
		case unix.ENOSYS, unix.ENOTSUP, unix.EINVAL, unix.EPERM:
			v.disabled = true
		}
		return 0, 0, e
	}
	if n == 0 {
		return 0, 0, syscall.EAGAIN
	}
	if n > uintptr(count) {
		return 0, 0, io.ErrUnexpectedEOF
	}
	for i := 0; i < int(n); i++ {
		msg := &v.headers[i]
		if msg.length > uint64(len(buffers[i])) || msg.Flags&unix.MSG_TRUNC != 0 {
			for j := 0; j < int(n); j++ {
				clear(buffers[j])
			}
			return 0, 0, io.ErrShortBuffer
		}
		if darwinMessagePeer(&msg.Msghdr, &v.names[i]) != peer {
			clear(buffers[i][:int(msg.length)])
			foreign++
			continue
		}
		if i != good {
			buffers[i], buffers[good] = buffers[good], buffers[i]
		}
		lengths[good] = int(msg.length)
		good++
	}
	return good, foreign, nil
}

// DarwinQUICReader serves one encrypted UDP datagram per Read. It drains
// only records already queued on this exact registered socket. QUIC and
// the negotiated packet transform still consume every record individually.
func DarwinQUICReader(conn net.Conn, read func([][]byte, []int) (int, error), current func() bool) net.Conn {
	if conn == nil || read == nil || current == nil || !current() {
		return conn
	}
	return &darwinQUICReader{Conn: conn, read: read, current: current}
}

type darwinQUICReader struct {
	net.Conn
	read         func([][]byte, []int) (int, error)
	current      func() bool
	readMu       sync.Mutex
	liveMu       sync.Mutex
	deadline     time.Time
	retired      bool
	frames       [4][]byte
	lengths      [4]int
	index, limit int
}

func (r *darwinQUICReader) discard() {
	for ; r.index < r.limit; r.index++ {
		clear(r.frames[r.index][:r.lengths[r.index]])
	}
}

func (r *darwinQUICReader) readable() error {
	r.liveMu.Lock()
	retired, until := r.retired, r.deadline
	r.liveMu.Unlock()
	if retired || !r.current() {
		return net.ErrClosed
	}
	if !until.IsZero() && !time.Now().Before(until) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (r *darwinQUICReader) Read(dst []byte) (int, error) {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	if err := r.readable(); err != nil {
		if err == net.ErrClosed {
			r.discard()
		}
		return 0, err
	}
	if r.index == r.limit {
		for i := range r.frames {
			if r.frames[i] == nil {
				r.frames[i] = make([]byte, 65535)
			}
		}
		n, err := r.read(r.frames[:], r.lengths[:])
		if err != nil {
			if r.readable() == net.ErrClosed {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		if n < 1 || n > len(r.frames) {
			return 0, io.ErrNoProgress
		}
		for i := 0; i < n; i++ {
			if r.lengths[i] < 0 || r.lengths[i] > len(r.frames[i]) {
				return 0, io.ErrShortBuffer
			}
		}
		r.index, r.limit = 0, n
		if err := r.readable(); err != nil {
			if err == net.ErrClosed {
				r.discard()
			}
			return 0, err
		}
	}
	i := r.index
	r.index++
	packet := r.frames[i][:r.lengths[i]]
	n := copy(dst, packet)
	clear(packet)
	return n, nil
}

func (r *darwinQUICReader) SetDeadline(t time.Time) error {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	if err := r.Conn.SetDeadline(t); err != nil {
		return err
	}
	r.deadline = t
	return nil
}
func (r *darwinQUICReader) SetReadDeadline(t time.Time) error {
	r.liveMu.Lock()
	defer r.liveMu.Unlock()
	if err := r.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	r.deadline = t
	return nil
}
func (r *darwinQUICReader) Close() error {
	r.liveMu.Lock()
	r.retired = true
	r.liveMu.Unlock()
	err := r.Conn.Close()
	r.readMu.Lock()
	r.discard()
	r.readMu.Unlock()
	return err
}

// Never convert a dial context into a connection lifetime. Use only
// the original retained peer's grant and its cancellation boundary.
func (c *desktopConnectedPacket) RouterVPNQUICReader(peer netip.AddrPort) net.Conn {
	if c == nil || c.packet == nil || c.packet.socket == nil {
		return c
	}
	s := c.packet.socket
	receive := c.RouterVPNFixedDatagrams(s.ctx, c, peer)
	return DarwinQUICReader(c, receive, func() bool { return s.allowed(peer) })
}
