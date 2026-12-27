//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func naiveLocalPair(t *testing.T, kind int) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fd, e := unix.Socketpair(unix.AF_UNIX, kind|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	open := func(n int) *net.UnixConn {
		f := os.NewFile(uintptr(n), "local")
		conn, e := net.FileConn(f)
		_ = f.Close()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		return conn.(*net.UnixConn)
	}
	return open(fd[0]), open(fd[1])
}
func naiveTestSocket(t *testing.T) *net.UDPConn {
	t.Helper()
	s, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = s.Close() })
	if e = s.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
		t.Fatal(e)
	}
	return s
}
func naiveTestReceiver(t *testing.T, up *net.UDPConn, peer netip.AddrPort) (*desktopConnectedPacket, *DesktopLinuxSocketPolicy) {
	t.Helper()
	policy := new(DesktopLinuxSocketPolicy)
	c := fixedBurstSocket(t.Context(), policy, up, up.LocalAddr().(*net.UDPAddr).AddrPort(), peer)
	s := c.packet.socket
	// A socket is a child of the broker. A local read cancellation must
	// not cancel the mock broker and start a real firewall revocation.
	s.broker.ctx = t.Context()
	t.Cleanup(s.cancel)
	policy.owner, policy.capture = s.broker.owner, s.broker.capture
	s.broker.source = policy
	policy.current.Store(true)
	policy.observed.Store(time.Now().UnixMilli())
	policy.options = DesktopLinuxSocketOptions{BufferTunnelUDP: true, UnwrappedTunnelUDP: true, NaiveH3UDP: true, PressurePeer: peer, ProxyBatchPeer: peer}
	raw, e := up.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	if peer.Addr().IsLoopback() {
		// Socket-pair traffic stays on loopback. The production installer
		// rejects loopback peers, checked separately with a literal test peer.
		c.packet.installFixedReader(raw, peer)
	} else {
		policy.prepareProxyReads(c.packet, raw)
	}
	return c, policy
}

func TestNaiveReceiveOwner(t *testing.T) {
	up := naiveTestSocket(t)
	peer := netip.MustParseAddrPort("192.0.2.47:443")
	c, policy := naiveTestReceiver(t, up, peer)
	pipe, _ := naiveLocalPair(t, unix.SOCK_DGRAM)
	tcp, _ := naiveLocalPair(t, unix.SOCK_STREAM)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	accept := func() bool { return c.RouterVPNNaiveReceive(ctx, c, pipe) != nil }
	if !accept() {
		t.Fatal("eligible protected socket pair rejected")
	}
	if c.RouterVPNNaiveReceive(ctx, c, tcp) != nil || c.RouterVPNNaiveReceive(ctx, c, up) != nil || c.RouterVPNNaiveReceive(ctx, up, pipe) != nil {
		t.Fatal("other owner")
	}
	o := policy.options
	for _, change := range []func(*DesktopLinuxSocketOptions){
		func(p *DesktopLinuxSocketOptions) { p.NaiveH3UDP = false },
		func(p *DesktopLinuxSocketOptions) { p.HostProtectionOff = true },
		func(p *DesktopLinuxSocketOptions) { p.UnwrappedTunnelUDP = false },
		func(p *DesktopLinuxSocketOptions) { p.PressurePeer = netip.AddrPort{} },
		func(p *DesktopLinuxSocketOptions) { p.ProxyBatchPeer = netip.AddrPort{} },
		func(p *DesktopLinuxSocketOptions) { p.PhysicalBatchPeer = peer },
	} {
		policy.options = o
		change(&policy.options)
		if accept() {
			t.Fatal("wrong peer or policy admitted")
		}
	}
	policy.options = o
	policy.current.Store(false)
	if accept() {
		t.Fatal("retired owner")
	}
	policy.current.Store(true)
	cancel()
	if accept() {
		t.Fatal("cancelled context")
	}
}

func TestNaiveReceivePacketOrder(t *testing.T) {
	up, server, other := naiveTestSocket(t), naiveTestSocket(t), naiveTestSocket(t)
	pipe, engine := naiveLocalPair(t, unix.SOCK_DGRAM)
	c, _ := naiveTestReceiver(t, up, server.LocalAddr().(*net.UDPAddr).AddrPort())
	pump := c.RouterVPNNaiveReceive(t.Context(), c, pipe)
	if pump == nil {
		t.Fatal("missing pair")
	}
	dst := up.LocalAddr().(*net.UDPAddr)
	quit := make(chan error, 1)
	write := func(s *net.UDPConn, data []byte) {
		n, e := s.WriteToUDP(data, dst)
		if e != nil || n != len(data) {
			t.Fatal(n, e)
		}
	}
	payload := func(i int) []byte {
		return bytes.Repeat([]byte{byte(i)}, []int{1, 3, 32, 1376, 1452, 8, 4119, 119}[i%8])
	}
	for start := 0; start < 96; start += 8 {
		write(other, []byte("foreign"))
		for i := start; i < start+8; i++ {
			write(server, payload(i))
		}
		if start == 0 {
			go func() { quit <- pump() }()
		}
		for i := start; i < start+8; i++ {
			var data [65535]byte
			n, e := engine.Read(data[:])
			if e != nil || !bytes.Equal(data[:n], payload(i)) {
				t.Fatalf("datagram %d, %d bytes, %v", i, n, e)
			}
		}
	}
	c.packet.socket.cancel()
	_ = up.SetReadDeadline(time.Now())
	select {
	case err := <-quit:
		if err == nil {
			t.Fatal("missing closure")
		}
	case <-time.After(time.Second):
		t.Fatal("receiver did not retire")
	}
}

type naiveWriteSteps struct{ syscall.RawConn }

func (naiveWriteSteps) Write(f func(uintptr) bool) error {
	for range 12 {
		if f(0) {
			return nil
		}
	}
	return errors.New("writer did not yield")
}
func TestNaiveReceivePartial(t *testing.T) {
	for _, name := range []string{"again", "declined", "revoked", "short", "error", "zero"} {
		pipe, rx := naiveLocalPair(t, unix.SOCK_DGRAM)
		packets := [][]byte{[]byte("a"), []byte("bc"), []byte("def"), []byte("ghij")}
		sizes := []int{1, 2, 3, 4}
		live := true
		calls := 0
		send := func(_ uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
			calls++
			if calls == 1 {
				m[0].size = 1
				if name == "revoked" {
					live = false
				}
				return 1, 0
			}
			if len(m) != 3 || m[0].header.Iov.Base != &packets[1][0] {
				t.Fatal("prefix replayed")
			}
			switch name {
			case "again":
				if calls == 2 {
					return -1, unix.EAGAIN
				}
				if calls == 3 {
					return -1, unix.EINTR
				}
			case "declined":
				return -1, unix.ENOSYS
			case "error":
				return -1, unix.EIO
			case "short":
				return 1, 0
			case "zero":
				return 0, 0
			}
			for i := range m {
				m[i].size = uint32(i + 2)
			}
			return len(m), 0
		}
		e := sendNaiveReady(naiveWriteSteps{}, pipe, packets, sizes, func() bool { return live }, send)
		switch name {
		case "revoked":
			if !errors.Is(e, net.ErrClosed) || calls != 1 {
				t.Fatal(e, calls)
			}
		case "error":
			if !errors.Is(e, unix.EIO) {
				t.Fatal(e)
			}
		case "short", "zero":
			if !errors.Is(e, io.ErrShortWrite) {
				t.Fatal(e)
			}
		case "again":
			if e != nil || calls != 4 {
				t.Fatal(e, calls)
			}
		case "declined":
			if e != nil {
				t.Fatal(e)
			}
			for i := 1; i < 4; i++ {
				var b [64]byte
				n, err := rx.Read(b[:])
				if err != nil || !bytes.Equal(b[:n], packets[i]) {
					t.Fatal(err, n, i)
				}
			}
		}
	}
}

func TestNaiveReceiveBlockedHandoffRetires(t *testing.T) {
	up, server := naiveTestSocket(t), naiveTestSocket(t)
	pipe, engine := naiveLocalPair(t, unix.SOCK_DGRAM)
	if err := pipe.SetWriteBuffer(4096); err != nil {
		t.Fatal(err)
	}
	if err := pipe.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	c, _ := naiveTestReceiver(t, up, server.LocalAddr().(*net.UDPAddr).AddrPort())
	pump := c.RouterVPNNaiveReceive(t.Context(), c, pipe)
	if pump == nil {
		t.Fatal("missing handoff")
	}
	p := c.packet
	p.readMu.Lock()
	r := p.ready.(*desktopFixedReader)
	p.readMu.Unlock()
	done := make(chan error, 1)
	go func() { done <- pump() }()
	pkt := make([]byte, 1300)
	for i := 0; i < 20; i++ {
		pkt[0] = byte(i)
		if _, e := server.WriteToUDP(pkt, up.LocalAddr().(*net.UDPAddr)); e != nil {
			t.Fatal(e)
		}
	}
	if err := engine.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, len(pkt))
	if n, e := engine.Read(data); e != nil || n != len(data) || data[0] != 0 {
		t.Fatal(n, e)
	}
	// Mirror stop's immediate cancellation and read interruption. This
	// fixture has a local socket, no privileged firewall control channel.
	p.socket.cancel()
	if e := up.SetReadDeadline(time.Now()); e != nil {
		t.Fatal(e)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("blocked local consumer pinned the revoked grant")
	}
	p.readMu.Lock()
	defer p.readMu.Unlock()
	r.erase()
	fixedCheckClean(t, r)
}

func TestNaiveRelayOutbound(t *testing.T) {
	for _, kind := range []string{"queued", "full", "sparse", "revoked", "cancelled", "wrong-format"} {
		t.Run(kind, func(t *testing.T) {
			peer := naiveTestSocket(t)
			protected := naiveTestSocket(t)
			c, policy := naiveTestReceiver(t, protected, peer.LocalAddr().(*net.UDPAddr).AddrPort())
			pipe, engine := naiveLocalPair(t, unix.SOCK_DGRAM)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "wrong-format" {
				stream, _ := naiveLocalPair(t, unix.SOCK_STREAM)
				a, b := c.RouterVPNNaiveRelay(ctx, c, stream)
				if a != nil || b != nil {
					t.Fatal("stream carrier accepted")
				}
				return
			}
			receive, send := c.RouterVPNNaiveRelay(ctx, c, pipe)
			if receive == nil || send == nil {
				t.Fatal("pair missing")
			}
			n := 1
			if kind == "queued" {
				n = 13
			} else if kind == "full" {
				n = 22
			}
			payload := func(i int) []byte {
				if kind == "full" {
					return bytes.Repeat([]byte{byte(i + 1)}, 1340+i)
				}
				if i == 6 {
					return []byte{}
				}
				return bytes.Repeat([]byte{byte(42 + i)}, 101+i*19)
			}
			for i := 0; i < n; i++ {
				if _, e := engine.Write(payload(i)); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "revoked" {
				policy.current.Store(false)
			}
			if kind == "cancelled" {
				cancel()
			}
			done := make(chan error, 1)
			go func() { done <- send() }()
			if kind == "revoked" || kind == "cancelled" {
				if err := peer.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				if n, _, err := peer.ReadFromUDPAddrPort(make([]byte, 2048)); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("denied data reached peer", n, err)
				}
			} else {
				for i := 0; i < n; i++ {
					var dst [2048]byte
					n, addr, e := peer.ReadFromUDPAddrPort(dst[:])
					if e != nil || addr != protected.LocalAddr().(*net.UDPAddr).AddrPort() || !bytes.Equal(dst[:n], payload(i)) {
						t.Fatal("record", i, n, e)
					}
				}
				if kind == "queued" {
					c.packet.socket.cancel()
				} else {
					cancel()
				}
			}
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("missing terminal error")
				}
			case <-time.After(time.Second):
				t.Fatal("cancellation stranded relay")
			}
			c.packet.socket.io.Wait()
		})
	}
}

// The protected UDP reader can return a full burst in one call. Cronet's
// private datagram socket must see exactly the same records in order.
func TestNaiveReceiveReadyVector(t *testing.T) {
	pipe, rx := naiveLocalPair(t, unix.SOCK_DGRAM)
	if err := rx.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := pipe.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	packets := make([][]byte, desktopKernelReadWidth)
	sizes := make([]int, len(packets))
	for i := range packets {
		sizes[i] = 1300 + i
		packets[i] = bytes.Repeat([]byte{byte(i + 1)}, sizes[i])
	}
	// Force a short successful first call, then verify the unsent suffix.
	calls := 0
	send := func(fd uintptr, v []desktopFixedMessage) (int, syscall.Errno) {
		calls++
		if calls == 1 {
			if len(v) != len(packets) {
				t.Fatal("split ready read", len(v))
			}
			v = v[:3]
		}
		return desktopSendMMsg(fd, v)
	}
	if err = sendNaiveReady(raw, pipe, packets, sizes, func() bool { return true }, send); err != nil {
		t.Fatal("ready browser receive", err)
	}
	if calls != 2 {
		t.Fatal("wrong number of prefix writes", calls)
	}
	var b [1500]byte
	for i := range packets {
		n, e := rx.Read(b[:])
		if e != nil || !bytes.Equal(b[:n], packets[i]) {
			t.Fatal("lost or duplicate datagram", i, n, e)
		}
	}
	if err := sendNaiveReady(raw, pipe, append(packets, nil), append(sizes, 0), func() bool { return true }, send); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal("over-capacity vector not rejected", err)
	}
}

func TestNaiveReadySegmentOwner(t *testing.T) {
	for _, tc := range []string{"owner", "no-room", "foreign", "stream", "retired", "dns", "two-owners"} {
		t.Run(tc, func(t *testing.T) {
			up := naiveTestSocket(t)
			peer := netip.MustParseAddrPort("192.0.2.47:443")
			if tc == "dns" {
				peer = netip.MustParseAddrPort("192.0.2.47:53")
			}
			c, policy := naiveTestReceiver(t, up, peer)
			packet := c.packet
			raw, err := up.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			packet.waitWritable = policy.sendReadiness(peer, raw)
			if tc != "no-room" {
				policy.prepareSendRoom(packet, raw)
			}
			if tc == "owner" && packet.room == nil {
				t.Fatal("missing measured send space")
			}
			kind := unix.SOCK_DGRAM
			if tc == "stream" {
				kind = unix.SOCK_STREAM
			}
			pipe, _ := naiveLocalPair(t, kind)
			exact := c
			switch tc {
			case "foreign":
				other := *c
				exact = &other
			case "retired":
				policy.current.Store(false)
			case "two-owners":
				policy.options.NativeQUICSocket = true
			}
			recv, send := c.RouterVPNNaiveRelay(t.Context(), exact, pipe)
			enabled := packet.room != nil && packet.room.segment.Load()
			if tc == "owner" {
				if recv == nil || send == nil || !enabled {
					t.Fatal("ready browser wire records missed Linux segmentation")
				}
				if policy.options.nativeSocketRequest(peer) != 0 || policy.options.receiveTarget(peer) != 10<<10 {
					t.Fatal("changed browser buffer policy")
				}
			} else if enabled {
				t.Fatal("unexpected batching permission")
			}
		})
	}
}

func TestNaiveSingleEnvelope(t *testing.T) {
	rx, tx := naiveTestSocket(t), naiveTestSocket(t)
	peer := tx.LocalAddr().(*net.UDPAddr).AddrPort()
	p, _ := naiveTestReceiver(t, rx, peer)
	owner := p.packet.ready.(*desktopFixedReader)
	if owner.gro == nil {
		t.Skip("requires UDP GRO")
	}
	defer owner.wipe()
	left, right := naiveLocalPair(t, unix.SOCK_DGRAM)
	raw, e := left.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	sink := &desktopNaiveSink{raw: raw, pipe: left, live: func() bool { return p.packet.socket.allowed(peer) }}
	for _, size := range []int{11, desktopFetchLimit, desktopFetchLimit + 4} {
		const mtu = 1250
		var expected [][]byte
		for i := range size {
			count := mtu
			if i == size-1 {
				count = 21
			}
			expected = append(expected, bytes.Repeat([]byte{byte(i + 1)}, count))
		}
		data := bytes.Join(expected, nil)
		n, _, err := tx.WriteMsgUDP(data, segmentControl(unix.UDP_SEGMENT, 2, mtu), rx.LocalAddr().(*net.UDPAddr))
		if err != nil || n != len(data) {
			t.Fatalf("GSO write %d %v", n, err)
		}
		for pos := 0; pos < size; {
			count, err := owner.deliver(t.Context(), p.packet, rx, nil, nil, sink)
			if err != nil {
				t.Fatal(err)
			}
			if count != min(size-pos, desktopFetchLimit) {
				t.Fatalf("split kernel envelope %d of %d", count, size-pos)
			}
			for i := range count {
				var packet [2048]byte
				got, err := right.Read(packet[:])
				if err != nil || !bytes.Equal(packet[:got], expected[pos+i]) {
					t.Fatal("wrong datagram", i, err)
				}
			}
			pos += count
		}
		fixedCheckClean(t, owner)
	}
}

// New sender-specific tests
func TestNaiveExpandedCancellation(t *testing.T) {
	pipe, _ := naiveLocalPair(t, unix.SOCK_DGRAM)
	raw, err := pipe.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var data [desktopFetchLimit][]byte
	var sizes [desktopFetchLimit]int
	for i := range data {
		data[i] = []byte{byte(i)}
		sizes[i] = 1
	}
	scratch := new([desktopFetchLimit]desktopFixedMessage)
	for _, stop := range []bool{true, false} {
		active, calls := true, 0
		send := func(_ uintptr, group []desktopFixedMessage) (int, syscall.Errno) {
			calls++
			if calls == 1 {
				if len(group) != desktopFetchLimit {
					t.Fatal("short initial group")
				}
				active = !stop
				for i := range 9 {
					group[i].size = 1
				}
				return 9, 0
			}
			if calls != 2 || len(group) != desktopFetchLimit-9 || group[0].header.Iov.Base != &data[9][0] {
				t.Fatal("prefix resent")
			}
			for i := range group {
				group[i].size = 1
			}
			return len(group), 0
		}
		err = sendNaiveGroup(raw, pipe, data[:], sizes[:], func() bool { return active }, send, scratch)
		if stop && (!errors.Is(err, net.ErrClosed) || calls != 1) || !stop && (err != nil || calls != 2) {
			t.Fatal("lost partial boundary", err, calls)
		}
		for _, msg := range scratch {
			if msg.header.Iov != nil || msg.size != 0 {
				t.Fatal("borrow retained")
			}
		}
	}
}
