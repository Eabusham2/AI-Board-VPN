//go:build darwin && !ios

package mobiletor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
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
		used := 0
		// Keep the amount of work in one callback bounded, even for a
		// flood of unrelated datagrams on an unconnected broker socket.
		var receiveErr error
		invalid := 0
		pollErr := raw.Read(func(fd uintptr) bool {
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
		if pollErr != nil || ctx.Err() != nil || !current() {
			for i := 0; i < used; i++ {
				clear(buffers[i][:lengths[i]])
			}
			if ctx.Err() != nil || pollErr == nil {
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
