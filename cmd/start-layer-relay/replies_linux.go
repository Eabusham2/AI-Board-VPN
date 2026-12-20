//go:build linux && !android

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"router-vpn/internal/directaes"
	"router-vpn/internal/startwhitening"
)

// Flow control on a multiplexed stream cannot see data waiting in the two
// extra relay queues. Keep the backend receive window local to loopback and
// limit unsent data on the client-facing socket. Leave in-flight TCP data
// and the remote receive window alone. Unsupported kernels retain defaults.
func boundRelayQueues(client, backend net.Conn) {
	local, ok := backend.(*net.TCPConn)
	if !ok {
		return
	}
	addr, ok := local.RemoteAddr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return
	}
	peer, ok := client.(*net.TCPConn)
	if !ok {
		return
	}
	raw, err := peer.SyscallConn()
	if err != nil {
		return
	}
	var applied bool
	if err := raw.Control(func(fd uintptr) {
		applied = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, 64<<10) == nil
	}); err == nil && applied {
		_ = local.SetReadBuffer(128 << 10)
	}
}

// Only the per-session, connected loopback upstream is read in batches.
// False leaves subsequent, unread replies to the original scalar loop.
func relayServiceReplies(c, up net.Conn, burstPort uint16, tunnel bool) (terminal bool) {
	udp, ok := up.(*net.UDPConn)
	if !ok {
		return false
	}
	peer, ok := udp.RemoteAddr().(*net.UDPAddr)
	if !ok || peer == nil || !peer.IP.IsLoopback() {
		return false
	}
	buffers := new(directaes.ReplyBuffers)
	writer := buffers.NewReplyWriter
	if tunnel {
		writer = buffers.NewTunnelReplyWriter
	}
	send := writer(c)
	if send == nil {
		return false
	}
	// The protected listener already reserves space for a burst. The
	// per-session loopback backend also receives bursts from the inner
	// tunnel. Never shrink an existing larger queue or change host limits.
	requestReplyBurst(udp)
	// Only enable read-ahead for the authenticated, paired transport set.
	// The writer keeps its own sealing buffers. The producer may reuse its
	// UDP input as soon as enqueue returns.
	var w *replyWindow
	if burstPort != 0 && peer.Port == int(burstPort) {
		select {
		case replyWindows <- struct{}{}:
			w = startReplyWindow(send, func() { _ = udp.Close() }, tunnel)
			send = w.enqueue
			sealed := buffers
			defer func() {
				if w.finish() != nil {
					terminal = true
				}
				clear(sealed[:])
				<-replyWindows
			}()
		default:
		}
	}
	// Paired local WG, AWG and QUIC services can send UDP segments.
	// Preserve the original connected reader for all other services.
	if burstPort != 0 && peer.Port == int(burstPort) && enableReplyGRO(udp) {
		if w != nil {
			// GRO has its own input storage. Use less than the unused
			// second ReplyBuffers for spill, and only under pressure.
			w.spare = replySpillBlocks
			w.onSpill = func() { widenBusyReply(udp) }
		} else {
			defer clear(buffers[:])
		}
		return drainGROReplies(udp.SetReadDeadline, ipv4.NewPacketConn(udp).ReadBatch, send)
	}
	if w != nil {
		// Non-GRO reads must never overlap the writer's sealing slots.
		buffers = new(directaes.ReplyBuffers)
	}
	return drainReplies(buffers, udp.SetReadDeadline, connectedReplyReader(udp, buffers), send)
}

func drainReplies(buffers *directaes.ReplyBuffers, deadline func(time.Time) error, read func([]ipv4.Message, int) (int, error), send func([][]byte) error) bool {
	var msgs [directaes.MaxReplyBatch]ipv4.Message
	var frames, storage [directaes.MaxReplyBatch][]byte
	defer clear(buffers[:])
	for i := range msgs {
		storage[i] = buffers.Payload(i)
		msgs[i].Buffers = storage[i : i+1 : i+1]
	}
	for {
		if deadline(time.Now().Add(idleTimeout)) != nil {
			return true
		}
		for i := range msgs {
			msgs[i].N = -1
			msgs[i].Flags = 0
			msgs[i].Addr = nil
		}
		// Go's UDP socket is nonblocking. ReadBatch waits for a first reply,
		// then drains available messages without waiting to fill this batch.
		n, err := read(msgs[:], 0)
		if n == -1 && err != nil {
			n = 0
		}
		if n < 0 || n > len(msgs) {
			return true
		}
		for i := 0; i < n; i++ {
			size := msgs[i].N
			if size < 0 || size > directaes.MaxDatagram || msgs[i].Flags&syscall.MSG_TRUNC != 0 {
				return true
			}
			frames[i] = storage[i][:size:size]
		}
		if n > 0 && send(frames[:n]) != nil {
			return true
		}
		if err != nil {
			return !unavailable(err) && !errors.Is(err, syscall.EAGAIN)
		}
		if n == 0 {
			return true
		}
	}
}

func unavailable(err error) bool {
	return errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EAFNOSUPPORT)
}

// NewPacketReplyWriter borrows the listener socket, never setting its
// deadlines or closing it. The accepted session supplies its fixed peer.
func (p *sharedUDP) NewPacketReplyWriter(peer netip.AddrPort, done <-chan struct{}) func(context.Context, [][]byte) (int, error) {
	if !peer.IsValid() || peer.Port() == 0 {
		return nil
	}
	writer := segmentReplies(net.UDPAddrFromAddrPort(peer), done, ipv4.NewPacketConn(p.UDPConn).WriteBatch)
	raw, err := p.UDPConn.SyscallConn()
	if err != nil || peer.Addr().IsLoopback() {
		return writer
	}
	return func(ctx context.Context, packets [][]byte) (int, error) {
		if len(packets) > 1 {
			if err := readyReply(raw, ctx, done); err != nil {
				return 0, err
			}
		}
		return writer(ctx, packets)
	}
}

// Return exactly the accepted prefix. Unsupported batching or backpressure
// leaves only the unsent suffix for the session's existing scalar writer.
func replySender(peer *net.UDPAddr, done <-chan struct{}, send func([]ipv4.Message, int) (int, error)) func(context.Context, [][]byte) (int, error) {
	var slots [directaes.MaxReadyReplies / 2]ipv4.Message
	disabled := false
	return func(ctx context.Context, packets [][]byte) (int, error) {
		if disabled || len(packets) < 2 || len(packets) > len(slots) {
			return 0, nil
		}
		msgs := slots[:len(packets)]
		defer clear(msgs)
		for i, packet := range packets {
			if len(packet) == 0 {
				return 0, io.ErrShortWrite
			}
			msgs[i] = ipv4.Message{Addr: peer, Buffers: packets[i : i+1 : i+1]}
		}
		for sent := 0; ; {
			select {
			case <-done:
				return sent, net.ErrClosed
			case <-ctx.Done():
				return sent, context.Cause(ctx)
			default:
			}
			n, err := send(msgs[sent:], syscall.MSG_DONTWAIT)
			// x/net propagates a raw -1 on kernel rejection.
			if n == -1 && err != nil {
				n = 0
			}
			if n < 0 || n > len(msgs)-sent {
				return sent, io.ErrShortWrite
			}
			if err != nil {
				sent += n
				if unavailable(err) {
					disabled = true
					return sent, nil
				}
				if errors.Is(err, syscall.EAGAIN) {
					return sent, nil
				}
				return sent, err
			}
			if n == 0 {
				return sent, io.ErrNoProgress
			}
			for i := sent; i < sent+n; i++ {
				if msgs[i].N != len(packets[i]) {
					return sent + n, io.ErrShortWrite
				}
			}
			sent += n
			if sent == len(msgs) {
				return sent, nil
			}
		}
	}
}

// Ask once on the session's connected socket, before the first batch read.
func requestReplyBurst(conn *net.UDPConn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		const request = 1 << 20
		size, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err == nil && size < 256<<10 {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, request)
		}
	})
}

// A stalled sender consumed every copy slot. Only a paired loopback
// session holding a read-ahead window can reach this one-shot request.
// The kernel still enforces its receive ceiling. Leave unrelated sockets,
// preconfigured buffers and the common listener untouched.
func widenBusyReply(conn *net.UDPConn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(h uintptr) {
		fd := int(h)
		size, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err == nil && size == 2<<20 {
			_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
		}
	})
}

// The local SS service can deliver multiple replies in one scheduler turn.
// Only the connected server-side socket receives these packets. The shared
// listener's deadlines and send buffer belong to all peers and must not change.
func configureLocalReplies(c *net.UDPConn, direct *directServer) bool {
	if direct == nil || len(direct.udp) == 0 {
		return false
	}
	target, ok := c.RemoteAddr().(*net.UDPAddr)
	if !ok || target.IP.To4() == nil || !target.IP.IsLoopback() {
		return false
	}
	raw, err := c.SyscallConn()
	if err == nil {
		_ = raw.Control(func(fd uintptr) {
			// ConfigureUDPSocket just requested 256 KiB on this new FD.
			size, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
			if e == nil && size == 2*startwhitening.UDPSocketBufferBytes {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
			}
		})
	}
	return true
}

// Limit the extra receive storage to four MiB across the process. Other
// peers keep the normal single-packet loop. No read waits for a batch to fill.
var whiteningBatches = make(chan struct{}, 8)

func localWhiteningReplies(c, ln *net.UDPConn, peer *net.UDPAddr, key [32]byte) bool {
	select {
	case whiteningBatches <- struct{}{}:
		defer func() { <-whiteningBatches }()
	default:
		return false
	}
	var msgs [directaes.MaxReplyBatch]ipv4.Message
	var bodies [directaes.MaxReplyBatch][]byte
	mem := make([]byte, 65535*len(msgs))
	defer clear(mem)
	for i := range msgs {
		bodies[i] = mem[i*65535 : (i+1)*65535 : (i+1)*65535]
		msgs[i].Buffers = bodies[i : i+1 : i+1]
	}
	read := ipv4.NewPacketConn(c).ReadBatch
	send := replySender(peer, nil, ipv4.NewPacketConn(ln).WriteBatch)
	widened := false
	for {
		if err := c.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			return true
		}
		for i := range msgs {
			msgs[i].N = -1
			msgs[i].Flags = 0
			msgs[i].Addr = nil
			bodies[i] = bodies[i][:cap(bodies[i])]
		}
		n, err := read(msgs[:], 0)
		if n <= 0 {
			return err != nil && !unavailable(err) && !errors.Is(err, syscall.EAGAIN)
		}
		if n > len(msgs) {
			return true
		}
		if n == len(msgs) && !widened {
			widenBusyReply(c)
			widened = true
		}
		vector := peer.IP.To4() != nil
		for i := range msgs[:n] {
			m := &msgs[i]
			if m.N < 0 || m.N > cap(bodies[i]) || m.Flags&syscall.MSG_TRUNC != 0 {
				return true
			}
			bodies[i] = bodies[i][:m.N]
			vector = vector && m.N != 0
			startwhitening.Whiten(bodies[i], bodies[i], key, 0)
		}
		sent := 0
		if vector {
			var writeErr error
			sent, writeErr = send(context.Background(), bodies[:n])
			if writeErr != nil && !errors.Is(writeErr, syscall.EINVAL) {
				return true
			}
		}
		// Retry only the unsent suffix. A zero-length datagram remains a
		// datagram, and the whitening offset always starts at zero.
		for _, b := range bodies[sent:n] {
			if wrote, e := ln.WriteToUDP(b, peer); e != nil || wrote != len(b) {
				return true
			}
		}
		if err != nil {
			return !unavailable(err) && !errors.Is(err, syscall.EAGAIN)
		}
	}
}

// The only distinction on the wire is the local source of a connected
// loopback hop. Neither side uses it for authentication. Keep the existing
// target, port and timeout, including when the local alias is unavailable.
func dialPacketService(target string, wireguard bool) (net.Conn, error) {
	if wireguard {
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}}
		c, err := d.Dial("udp4", target)
		if err == nil || !errors.Is(err, syscall.EADDRNOTAVAIL) {
			return c, err
		}
	}
	return net.DialTimeout("udp4", target, 5*time.Second)
}

// A burst can exhaust the shared send queue before its last datagram.
// Check readiness only for the connected destination selected at the
// handshake. Never change deadlines on the shared listener, or hold a
// descriptor reference across an unbounded wait.
func readyReply(raw syscall.RawConn, ctx context.Context, done <-chan struct{}) error {
	timeout := 0
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-done:
			return net.ErrClosed
		default:
		}
		available := false
		if err := raw.Control(func(fd uintptr) {
			poll := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
			n, e := unix.Poll(poll[:], timeout)
			// A socket error or an unsupported poll is handled by the
			// ordinary writer, which owns partial-progress accounting.
			available = n > 0 || (e != nil && !errors.Is(e, unix.EINTR))
		}); err != nil {
			return err
		}
		if available {
			return nil
		}
		// No timer runs on writable sockets. Recheck per-session retirement
		// while the descriptor remains occupied by another reply.
		timeout = 1
	}
}
