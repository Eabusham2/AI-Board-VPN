//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type fixedBurstAuthority struct {
	DesktopSocketPolicy
	observations atomic.Int64
	revoked      atomic.Int64
	onCurrent    func(int64)
}

func (a *fixedBurstAuthority) Current(DesktopSocketCapture, DesktopSocketKernelOwner) bool {
	n := a.observations.Add(1)
	if a.onCurrent != nil {
		a.onCurrent(n)
	}
	return true
}
func (a *fixedBurstAuthority) Revoke(context.Context, DesktopSocketGrant) error {
	a.revoked.Add(1)
	return nil
}

func fixedBurstSocket(ctx context.Context, authority DesktopSocketPolicy, raw net.PacketConn, local, peer netip.AddrPort) *desktopConnectedPacket {
	ctx, cancel := context.WithCancel(ctx)
	owner := DesktopSocketKernelOwner{Kind: "unix-isolated-uid", Generation: 1, ProcessID: 1}
	capture := DesktopSocketCapture{SessionID: "synthetic"}
	b := &DesktopSocketBroker{ctx: ctx, policy: authority, capture: capture, owner: owner, current: func() bool { return true }}
	g := DesktopSocketGrant{SocketID: "fixed-test", Network: "udp", Capture: capture, Remote: peer, Local: local, Sequence: 9,
		Binding: DesktopSocketBinding{Owner: owner, InterfaceName: "lo", InterfaceIndex: 1, LocalAddress: local.Addr()}}
	now := time.Now().UnixMilli()
	permit := &desktopSocketPeer{valid: true, request: g, receipt: DesktopSocketReceipt{Grant: g, ObservedAt: now, ExpiresAt: now + 9000}}
	s := &desktopSocket{ctx: ctx, cancel: cancel, broker: b, packet: raw, remote: peer, local: local, id: g.SocketID, network: "udp", binding: g.Binding,
		peers: map[netip.AddrPort]*desktopSocketPeer{peer: permit}, done: make(chan struct{}), operation: make(chan struct{})}
	close(s.operation)
	b.sockets = map[*desktopSocket]struct{}{s: {}}
	return &desktopConnectedPacket{packet: &desktopSocketPacket{socket: s, connected: true}, remote: net.UDPAddrFromAddrPort(peer)}
}
func fixedOutputSlots() ([][]byte, []int) {
	p := make([][]byte, 4)
	for i := range p {
		p[i] = make([]byte, 65535)
	}
	return p, make([]int, 4)
}

type fixedModelSource struct {
	syscall.RawConn
	load func() error
}

func (s *fixedModelSource) Read(func(uintptr) bool) error { return s.load() }
func fixedTransfer(t *testing.T) (*desktopConnectedPacket, *desktopFixedReader, *net.UDPConn, *fixedModelSource) {
	peer := netip.MustParseAddrPort("192.0.2.5:4997")
	udp := &net.UDPConn{}
	auth := new(fixedBurstAuthority)
	c := fixedBurstSocket(t.Context(), auth, udp, netip.MustParseAddrPort("192.0.2.4:4991"), peer)
	k := new(fixedModelSource)
	r := &desktopFixedReader{peer: peer, raw: k}
	return c, r, udp, k
}
func (r *desktopFixedReader) group(good bool) {
	r.end, r.errno = r.limit, 0
	for i := 0; i < r.limit; i++ {
		a := &r.names[i]
		binary.NativeEndian.PutUint16(a[:2], unix.AF_INET)
		binary.BigEndian.PutUint16(a[2:4], r.peer.Port())
		if !good {
			binary.BigEndian.PutUint16(a[2:4], r.peer.Port()+1)
		}
		addr := r.peer.Addr().As4()
		copy(a[4:8], addr[:])
		r.frames[i].header.Namelen = unix.SizeofSockaddrInet4
		r.frames[i].size = 3
		copy(r.record(i), []byte{0xff, byte(i), 0x81})
	}
}
func fixedCheckClean(t *testing.T, r *desktopFixedReader) {
	if r.head != 0 || r.end != 0 {
		t.Fatal("unclaimed")
	}
	for i := range desktopFixedWidth + len(r.overflow) {
		if r.names[i] != [unix.SizeofSockaddrInet6]byte{} || *(*[65535]byte)(r.record(i)) != [65535]byte{} {
			t.Fatal("retained private bytes")
		}
	}
}
func TestFixedModelOrder(t *testing.T) {
	c, r, u, k := fixedTransfer(t)
	p, n := fixedOutputSlots()
	calls := 0
	k.load = func() error { calls++; r.group(calls > 1); return nil }
	for l := 1; l <= 4; l++ {
		m, e := r.read(t.Context(), c.packet, u, p[:l], n[:l])
		if m != l || e != nil {
			t.Fatal(m, e)
		}
		for i := 0; i < l; i++ {
			if n[i] != 3 || !bytes.Equal(p[i][:n[i]], []byte{0xff, byte(i), 0x81}) {
				t.Fatal("order")
			}
		}
		fixedCheckClean(t, r)
	}
	calls = 0
	k.load = func() error { calls++; r.group(false); return nil }
	if m, e := r.read(t.Context(), c.packet, u, p, n); m != 0 || e == nil || calls != (DesktopSocketPeerLimit+3)/4 {
		t.Fatal("unbounded filtering", calls, m, e)
	}
	fixedCheckClean(t, r)
}
func TestFixedModelDenials(t *testing.T) {
	for mode := 0; mode < 5; mode++ {
		c, r, u, k := fixedTransfer(t)
		ctx, stop := context.WithCancel(t.Context())
		packets, n := fixedOutputSlots()
		k.load = func() error {
			r.group(true)
			switch mode {
			case 0:
				stop()
			case 1:
				r.frames[2].header.Flags = unix.MSG_TRUNC
			case 2:
				r.frames[3].size = 69400
			case 3:
				return os.ErrDeadlineExceeded
			case 4:
				r.end = 0
			}
			return nil
		}
		m, e := r.read(ctx, c.packet, u, packets, n)
		if m != 0 || e == nil {
			t.Fatal("bad return", mode)
		}
		fixedCheckClean(t, r)
		for i := range packets {
			if n[i] != 0 || packets[i][0] != 0 {
				t.Fatal("leak")
			}
		}
		stop()
	}
	c, r, u, k := fixedTransfer(t)
	p, n := fixedOutputSlots()
	var attempts int
	k.load = func() error { attempts++; r.end = -1; r.errno = unix.ENOSYS; return nil }
	for range 2 {
		m, e := r.read(t.Context(), c.packet, u, p, n)
		if m != 0 || e != errDesktopFixedUnsupported || attempts != 1 {
			t.Fatal("bad scalar transition")
		}
		fixedCheckClean(t, r)
	}
}
func TestFixedModelRevocation(t *testing.T) {
	c, r, u, k := fixedTransfer(t)
	p, n := fixedOutputSlots()
	crossed := make(chan struct{})
	resume := make(chan struct{})
	k.load = func() error { r.group(true); close(crossed); <-resume; return nil }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, e := r.read(ctx, c.packet, u, p, n); done <- e }()
	<-crossed
	cancel()
	close(resume)
	if e := <-done; !errors.Is(e, net.ErrClosed) {
		t.Fatal(e)
	}
	fixedCheckClean(t, r)
	for i := range p {
		if n[i] != 0 || p[i][0] != 0 {
			t.Fatal("live packet after retirement")
		}
	}
}

// Exercise the Linux syscall on loopback. Grant admission is tested separately
// because the shipping owner never creates a new loopback data grant.
func TestProtectedLinuxImmediateReceive(t *testing.T) {
	if unsafe.Sizeof(desktopFixedMessage{}) != 64 {
		t.Fatal("unexpected mmsghdr layout")
	}
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	rx, tx, other := listen(), listen(), listen()
	local := rx.LocalAddr().(*net.UDPAddr)
	peer := tx.LocalAddr().(*net.UDPAddr).AddrPort()
	auth := new(fixedBurstAuthority)
	c := fixedBurstSocket(t.Context(), auth, rx, local.AddrPort(), peer)
	defer c.Close()
	raw, err := rx.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	r := &desktopFixedReader{raw: raw, peer: peer}
	r.receive = r.poll
	send := func(u *net.UDPConn, data string) {
		if n, err := u.WriteToUDP([]byte(data), local); err != nil || n != len(data) {
			t.Fatal(n, err)
		}
	}
	p, n := fixedOutputSlots()
	if err := rx.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	send(tx, "first")
	send(other, "foreign")
	send(tx, "")
	send(tx, "last")
	got, err := r.read(t.Context(), c.packet, rx, p, n)
	if err != nil || got != 3 || string(p[0][:n[0]]) != "first" || n[1] != 0 || string(p[2][:n[2]]) != "last" {
		t.Fatal("invalid group", got, err, n)
	}
	fixedCheckClean(t, r)
	send(tx, "single")
	got, err = r.read(t.Context(), c.packet, rx, p, n)
	if err != nil || got != 1 || string(p[0][:n[0]]) != "single" {
		t.Fatal("waited for more packets", got, err)
	}
	if err := rx.SetReadDeadline(time.Now().Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if m, e := r.read(t.Context(), c.packet, rx, p, n); m != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("ignored deadline", m, e)
	}
	fixedCheckClean(t, r)
}

func TestProxyDatagramsOrderAndRevocation(t *testing.T) {
	c, r, _, raw := fixedTransfer(t)
	p := c.packet
	// fixedTransfer supplies a model reader without an OS descriptor.
	defer p.socket.cancel()
	p.ready = r
	reads := 0
	raw.load = func() error {
		reads++
		r.group(true)
		// A foreign middle record cannot discard the valid suffix.
		r.names[1][3] ^= 1
		return nil
	}
	var buf [5]byte
	for i, want := range []byte{0, 2, 3} {
		if i == 1 {
			p.socket.readUntil = time.Now().Add(-time.Second)
			if n, err := c.Read(buf[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("pending deadline", n, err)
			}
			p.socket.readUntil = time.Time{}
		}
		n, err := c.Read(buf[:])
		if n != 3 || err != nil || buf[1] != want || reads != 1 {
			t.Fatal(n, err, buf, want, reads)
		}
	}
	fixedCheckClean(t, r)
	if n, err := c.Read(buf[:1]); n != 1 || err != nil || reads != 2 {
		t.Fatal("short receive", n, err)
	}
	s := p.socket
	peer := s.peers[s.remote]
	peer.mu.Lock()
	peer.valid = false
	peer.mu.Unlock()
	before := buf
	if n, err := c.Read(buf[:]); n != 0 || !errors.Is(err, net.ErrClosed) || buf != before {
		t.Fatal("released stale bytes", n, err)
	}
	fixedCheckClean(t, r)
}

func TestProxyDatagramsRealSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		return u
	}
	rx, tx, other := listen(), listen(), listen()
	local := rx.LocalAddr().(*net.UDPAddr)
	peer := tx.LocalAddr().(*net.UDPAddr).AddrPort()
	c := fixedBurstSocket(t.Context(), new(fixedBurstAuthority), rx, local.AddrPort(), peer)
	defer c.Close()
	raw, err := rx.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	r := &desktopFixedReader{peer: peer, raw: raw}
	r.receive = r.poll
	c.packet.ready = r
	if err := rx.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for i, u := range []*net.UDPConn{tx, other, tx, tx} {
		if n, e := u.WriteToUDP([]byte{byte(i)}, local); n != 1 || e != nil {
			t.Fatal(n, e)
		}
	}
	for _, want := range []byte{0, 2, 3} {
		var b [8]byte
		if n, e := c.Read(b[:]); n != 1 || b[0] != want || e != nil {
			t.Fatal(n, b[0], e)
		}
	}
	fixedCheckClean(t, r)
	if _, e := tx.WriteToUDP(nil, local); e != nil {
		t.Fatal(e)
	}
	var temp [1]byte
	if n, e := c.Read(temp[:]); n != 0 || e != nil {
		t.Fatal("empty packet lost", n, e)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	fixedCheckClean(t, r)
}

func TestProxyDatagramsAdmission(t *testing.T) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	raw, err := u.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("192.0.2.47:443")
	policy := &DesktopLinuxSocketPolicy{}
	owner := fixedBurstSocket(t.Context(), policy, u, u.LocalAddr().(*net.UDPAddr).AddrPort(), peer)
	p, s := owner.packet, owner.packet.socket
	defer s.cancel()
	policy.owner, policy.capture = s.broker.owner, s.broker.capture
	s.broker.source = policy
	policy.current.Store(true)
	policy.observed.Store(time.Now().UnixMilli())
	base := DesktopLinuxSocketOptions{BufferTunnelUDP: true, UnwrappedTunnelUDP: true, PressurePeer: peer, ProxyBatchPeer: peer}
	for _, alter := range []func(*DesktopLinuxSocketOptions){
		func(o *DesktopLinuxSocketOptions) { o.ProxyBatchPeer = netip.AddrPort{} },
		func(o *DesktopLinuxSocketOptions) { o.HostProtectionOff = true },
		func(o *DesktopLinuxSocketOptions) { o.UnwrappedTunnelUDP = false },
		func(o *DesktopLinuxSocketOptions) { o.PhysicalBatchPeer = peer },
		func(o *DesktopLinuxSocketOptions) { o.PressurePeer = netip.MustParseAddrPort("192.0.2.47:53") },
	} {
		policy.options = base
		alter(&policy.options)
		policy.prepareProxyReads(p, raw)
		if p.ready != nil {
			t.Fatal("unexpected authority")
		}
	}
	policy.options = base
	policy.prepareProxyReads(p, raw)
	if p.ready == nil {
		t.Fatal("eligible dedicated UDP reader missing")
	}
}

type fixedWriteModel struct{ syscall.RawConn }

func (*fixedWriteModel) Write(call func(uintptr) bool) error {
	for i := 0; i < 6; i++ {
		if call(0) {
			return nil
		}
	}
	return errors.New("readiness did not resume")
}
func TestFixedSendPartialAndRevocation(t *testing.T) {
	for _, how := range []string{"complete", "revoked", "error", "deadline", "invalid"} {
		c, _, _, _ := fixedTransfer(t)
		p, s := c.packet, c.packet.socket
		in := [][]byte{{202, 1}, {202, 2}, {202, 3}, {202, 4}}
		if how == "invalid" {
			in[3] = in[3][:1]
		}
		waits, submissions := 0, 0
		p.waitWritable = func() error {
			waits++
			if waits == 2 && how == "deadline" {
				return os.ErrDeadlineExceeded
			}
			return nil
		}
		var emitted []byte
		send := func(_ uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
			submissions++
			switch submissions {
			case 1:
				return -1, unix.EINTR
			case 2:
				return -1, unix.EAGAIN
			}
			if len(m) != 4-len(emitted) {
				t.Fatal("resubmitted prefix", len(m), len(emitted))
			}
			if len(emitted) > 0 && how == "error" {
				return -1, unix.EIO
			}
			for i := range m[:2] {
				h := m[i].header
				if h.Iov.Len != 1 || h.Namelen != unix.SizeofSockaddrInet4 || h.Iovlen != 1 {
					t.Fatal("invalid frame")
				}
				emitted = append(emitted, *h.Iov.Base)
				m[i].size = 1
			}
			if how == "revoked" {
				s.broker.current = func() bool { return false }
			}
			return 2, 0
		}
		err := p.sendFixed(t.Context(), &fixedWriteModel{}, s.remote, in, 1, send)
		switch how {
		case "complete":
			if err != nil || !bytes.Equal(emitted, []byte{1, 2, 3, 4}) || waits != 2 {
				t.Fatal("ordered send", emitted, err)
			}
		case "invalid":
			if err == nil || waits != 0 || submissions != 0 {
				t.Fatal("partial admission", err)
			}
		default:
			expected := map[string]error{"revoked": net.ErrClosed, "error": unix.EIO, "deadline": os.ErrDeadlineExceeded}
			if !errors.Is(err, expected[how]) || !bytes.Equal(emitted, []byte{1, 2}) {
				t.Fatal(how, emitted, err)
			}
		}
		s.cancel()
	}
}

func TestFixedSendRealLinux(t *testing.T) {
	for _, ip := range []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback} {
		network := "udp4"
		if ip.To4() == nil {
			network = "udp6"
		}
		tx, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		rx, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
		if err != nil {
			tx.Close()
			t.Fatal(err)
		}
		remote := rx.LocalAddr().(*net.UDPAddr).AddrPort()
		c := fixedBurstSocket(t.Context(), new(fixedBurstAuthority), tx, tx.LocalAddr().(*net.UDPAddr).AddrPort(), remote)
		raw, err := tx.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		p := c.packet
		data := [][]byte{{7, 8, 0}, {7, 8, 1, 2, 3}, {7, 8, 3, 9}, {7, 8, 5, 4, 3, 2, 1}}
		if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		for _, send := range []desktopSendCall{desktopSendMMsg, func(uintptr, []desktopFixedMessage) (int, syscall.Errno) { return -1, unix.ENOSYS }} {
			if err := p.sendFixed(t.Context(), raw, remote, data, 2, send); err != nil {
				t.Fatal(err)
			}
			for _, want := range data {
				var buf [8]byte
				n, addr, err := rx.ReadFromUDPAddrPort(buf[:])
				if err != nil || addr != p.socket.local || !bytes.Equal(buf[:n], want[2:]) {
					t.Fatal("wire mismatch", n, addr, err)
				}
			}
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		rx.Close()
	}
}

func TestFixedModelKernelBurst(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		c, r, udp, raw := fixedTransfer(t)
		packets, sizes := fixedOutputSlots()
		calls := 0
		raw.load = func() error {
			calls++
			if calls <= 2 && r.limit != 4 || calls == 3 && r.limit != 8 {
				t.Fatal("incorrect kernel width", calls, r.limit)
			}
			r.group(true)
			if calls == 4 {
				r.end = 1
				for i := 1; i < r.limit; i++ {
					clear(r.record(i))
					clear(r.names[i][:])
				}
			}
			return nil
		}
		for step := 0; step < 3; step++ {
			if n, e := r.read(t.Context(), c.packet, udp, packets, sizes); n != 4 || e != nil {
				t.Fatal(n, e)
			}
		}
		if calls != 3 || r.head != 4 || r.end != 8 {
			t.Fatal("ready suffix was discarded or waited on")
		}
		if revoke {
			c.packet.socket.mu.Lock()
			c.packet.socket.closing = true
			c.packet.socket.mu.Unlock()
			n, e := r.read(t.Context(), c.packet, udp, packets, sizes)
			if n != 0 || !errors.Is(e, net.ErrClosed) {
				t.Fatal("revocation ignored", n, e)
			}
		} else {
			n, e := r.read(t.Context(), c.packet, udp, packets, sizes)
			if n != 4 || e != nil || calls != 3 {
				t.Fatal("unnecessary read", n, e, calls)
			}
			for i := range n {
				if sizes[i] != 3 || packets[i][1] != byte(4+i) {
					t.Fatal("duplicate or reordered suffix")
				}
			}
			if n, e := r.read(t.Context(), c.packet, udp, packets, sizes); n != 1 || e != nil || r.readWidth(32, 4) != 4 {
				t.Fatal("sparse traffic still using wider vector")
			}
		}
		fixedCheckClean(t, r)
	}
}

func TestReadyWriteAccounting(t *testing.T) {
	probes := 0
	q := &desktopSendRoom{available: func() int { probes++; return 8 }}
	for i := 0; i < 3; i++ {
		if !q.reserve(4, 1500) {
			t.Fatal("rejected measured headroom")
		}
		q.finish()
	}
	if probes != 2 || q.slots != 4 {
		t.Fatal("incorrect write accounting", q.slots, probes)
	}
	if q.reserve(1, 1501) {
		t.Fatal("jumbo send admitted")
	}
	q.finish()
	if q.slots != 0 || q.writers != 0 {
		t.Fatal("stale credit")
	}
	if !q.reserve(1, 128) || q.reserve(1, 128) {
		t.Fatal("overlapping callers used a shared estimate")
	}
	q.finish()
	q.finish()
	if q.slots != 0 || q.writers != 0 {
		t.Fatal("concurrent sends retained headroom")
	}
	q.available = func() int { return 0 }
	if q.reserve(2, 32) {
		t.Fatal("busy socket lost the original gate")
	}
	q.finish()
}

func TestReadyWriteVectorRelease(t *testing.T) {
	w := desktopWriteVectors.Get().(*desktopWriteVector)
	w.ctx = t.Context()
	w.socket = new(desktopSocket)
	w.first = 3
	w.last = 4
	w.valid = func() bool { return true }
	w.send = desktopSendMMsg
	for i := range w.vec {
		w.vec[i].Base = new(byte)
	}
	for i := range w.frames {
		w.frames[i].header.Iov = &w.vec[i]
		w.frames[i].header.Name = &w.name[0]
	}
	w.release()
	next := desktopWriteVectors.Get().(*desktopWriteVector)
	defer next.release()
	if next.ctx != nil || next.send != nil || next.valid != nil || next.socket != nil || next.peer.IsValid() || next.poll == nil || next.first != 0 || next.last != 0 {
		t.Fatal("writer retained a previous socket")
	}
	for i := range next.vec {
		if next.vec[i].Base != nil {
			t.Fatal("writer retained a scatter list reference", i)
		}
	}
	for i := range next.frames {
		if next.frames[i].header.Name != nil || next.frames[i].header.Iov != nil {
			t.Fatal("writer retained data")
		}
	}
}
func TestReadyWriteKernelGate(t *testing.T) {
	up := naiveTestSocket(t)
	peer := netip.MustParseAddrPort("192.0.2.47:443")
	conn, policy := naiveTestReceiver(t, up, peer)
	p := conn.packet
	raw, e := up.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	p.waitWritable = policy.sendReadiness(peer, raw)
	if p.waitWritable == nil {
		t.Fatal("missing original gate")
	}
	for _, drop := range []string{"foreign", "not-direct", "parent", "protection"} {
		original := policy.options
		switch drop {
		case "foreign":
			policy.options.PressurePeer = netip.AddrPort{}
		case "not-direct":
			policy.options.UnwrappedTunnelUDP = false
		case "parent":
			p.socket.parent = new(desktopSocket)
		case "protection":
			policy.options.HostProtectionOff = true
		}
		policy.prepareSendRoom(p, raw)
		if p.room != nil {
			t.Fatal(drop)
		}
		p.socket.parent = nil
		policy.options = original
	}
	if e = up.SetWriteBuffer(128 << 10); e != nil {
		t.Fatal(e)
	}
	policy.prepareSendRoom(p, raw)
	if p.room == nil || !p.room.reserve(1, 1250) {
		t.Fatal("empty protected socket could not use its existing space")
	}
	p.room.finish()
	if e = up.SetWriteBuffer(2048); e != nil {
		t.Fatal(e)
	}
	p.room.slots = 0
	if p.room.reserve(1, 1250) {
		t.Fatal("unknown or too small a grant")
	}
	p.room.finish()
}

func TestReadyWriteFallback(t *testing.T) {
	c, _, _, _ := fixedTransfer(t)
	p := c.packet
	fake := &fixedWriteModel{}
	data := [][]byte{{3}, {4}, {5}, {6}}
	gates := 0
	p.waitWritable = func() error { gates++; return nil }
	p.room = &desktopSendRoom{available: func() int { return 8 }}
	loops := 0
	send := func(_ uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
		loops++
		for i := range m {
			m[i].size = 1
		}
		if loops == 1 {
			return 1, 0
		}
		if len(m) != 3 {
			t.Fatal("replayed prefix")
		}
		return 3, 0
	}
	if e := p.sendFixed(t.Context(), fake, p.socket.remote, data, 0, send); e != nil {
		t.Fatal(e)
	}
	if gates != 1 || loops != 2 || p.room.writers != 0 {
		t.Fatal(gates, loops)
	}
	p.room.slots = 0
	p.room.available = func() int { return 0 }
	p.waitWritable = func() error { p.socket.mu.Lock(); p.socket.closing = true; p.socket.mu.Unlock(); return nil }
	if e := p.sendFixed(t.Context(), fake, p.socket.remote, data, 0, send); !errors.Is(e, net.ErrClosed) || loops != 2 {
		t.Fatal(e, loops)
	}
}

func TestFixedModelHandoffRevocation(t *testing.T) {
	for _, mode := range []string{"filled", "sampled", "published", "next"} {
		t.Run(mode, func(t *testing.T) {
			c, r, u, k := fixedTransfer(t)
			defer c.packet.socket.cancel()
			packets, sizes := fixedOutputSlots()
			p, s := c.packet, c.packet.socket
			live := true
			s.broker.current = func() bool { return live }
			k.load = func() error {
				r.group(true)
				if mode == "filled" {
					live = false
				}
				return nil
			}
			if mode == "sampled" {
				p.countdown = 2
				p.pressure = func() { live = false }
			}
			if mode == "published" {
				s.broker.current = func() bool { return packets[0][0] == 0 }
			}
			if mode == "next" {
				p.ready = r
				if got, err := c.Read(packets[0]); got != 3 || err != nil {
					t.Fatal(got, err)
				}
				clear(packets[0])
				peer := s.peers[r.peer]
				peer.mu.Lock()
				peer.receipt.ExpiresAt = time.Now().Add(-time.Second).UnixMilli()
				peer.mu.Unlock()
				if got, err := c.Read(packets[0]); got != 0 || !errors.Is(err, net.ErrClosed) {
					t.Fatal(got, err)
				}
			} else {
				if got, err := r.read(t.Context(), p, u, packets, sizes); got != 0 || !errors.Is(err, net.ErrClosed) {
					t.Fatal(got, err)
				}
			}
			fixedCheckClean(t, r)
			for i, b := range packets {
				if sizes[i] != 0 || !bytes.Equal(b, make([]byte, len(b))) {
					t.Fatal("revoked data exposed", i)
				}
			}
			s.io.Wait()
		})
	}
}

func TestFixedModelSendRenewalBoundaries(t *testing.T) {
	c, r, _, _ := fixedTransfer(t)
	s := c.packet.socket
	defer s.cancel()
	if err := c.packet.beginSend(r.peer); err != nil {
		t.Fatal(err)
	}
	s.io.Done()
	s.cancel()
	if err := c.packet.beginSend(r.peer); !errors.Is(err, net.ErrClosed) {
		t.Fatal("cancelled ownership", err)
	}
	s.io.Wait()
}

func TestFixedModelAdaptiveHandoff(t *testing.T) {
	c, r, u, raw := fixedTransfer(t)
	defer c.packet.socket.cancel()
	packets := make([][]byte, desktopKernelReadWidth)
	sizes := make([]int, len(packets))
	for i := range packets {
		packets[i] = make([]byte, 65535)
	}
	loads := 0
	for i, want := range []int{4, 4, 8, 8, 1, 4} {
		raw.load = func() error {
			loads++
			if r.limit != want && want != 1 {
				t.Fatalf("unexpected kernel slot budget %d at %d", r.limit, i)
			}
			r.group(true)
			if want == 1 {
				for j := 1; j < r.end; j++ {
					clear(r.record(j))
					clear(r.names[j][:])
				}
				r.end = 1
			}
			return nil
		}
		n, err := r.read(t.Context(), c.packet, u, packets, sizes)
		if err != nil || n != want || loads != i+1 {
			t.Fatal(i, n, err, loads)
		}
		for j := range n {
			if sizes[j] != 3 || packets[j][1] != byte(j) {
				t.Fatal("wrong record", j)
			}
		}
		fixedCheckClean(t, r)
	}
}

func TestFixedModelAdaptiveRetirement(t *testing.T) {
	c, r, u, raw := fixedTransfer(t)
	defer c.packet.socket.cancel()
	r.fullReads = 2
	raw.load = func() error { r.group(true); return nil }
	packets := make([][]byte, desktopKernelReadWidth)
	sizes := make([]int, len(packets))
	for i := range packets {
		packets[i] = make([]byte, 65535)
	}
	c.packet.countdown = 6
	c.packet.pressure = func() { c.packet.socket.broker.current = func() bool { return false } }
	if n, e := r.read(t.Context(), c.packet, u, packets, sizes); n != 0 || !errors.Is(e, net.ErrClosed) {
		t.Fatal(n, e)
	}
	for i, p := range packets {
		if sizes[i] != 0 || p[0] != 0 {
			t.Fatal("late handoff", i)
		}
	}
	fixedCheckClean(t, r)
}

func TestFixedSendActualBurst(t *testing.T) {
	up := naiveTestSocket(t)
	remote := naiveTestSocket(t)
	target := remote.LocalAddr().(*net.UDPAddr).AddrPort()
	owner := new(fixedBurstAuthority)
	c := fixedBurstSocket(t.Context(), owner, up, up.LocalAddr().(*net.UDPAddr).AddrPort(), target)
	p := c.packet
	defer p.socket.cancel()
	raw, err := up.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var frames [desktopKernelReadWidth][]byte
	for i := range frames {
		frames[i] = bytes.Repeat([]byte{byte(i + 1)}, 100+i)
	}
	if err = p.sendFixed(t.Context(), raw, target, frames[:], 0, desktopSendMMsg); err != nil {
		t.Fatal(err)
	}
	for i := range frames {
		var b [128]byte
		n, addr, e := remote.ReadFromUDPAddrPort(b[:])
		if e != nil || addr != p.socket.local || !bytes.Equal(b[:n], frames[i]) {
			t.Fatal(i, n, e)
		}
	}
}

// Simulate a device that posts a complete receive group every time the
// previous one drains. Each poll can only take the slots advertised to it.
func TestFixedLinuxReadyTail(t *testing.T) {
	for _, width := range []int{5, 6, 7, 8} {
		c, r, udp, source := fixedTransfer(t)
		slots := make([][]byte, desktopKernelReadWidth)
		for i := range slots {
			slots[i] = make([]byte, 65535)
		}
		sizes := make([]int, len(slots))
		remain, calls, next := 0, 0, 0
		source.load = func() error {
			calls++
			if remain < 1 {
				t.Fatal("read attempted after the ready group drained")
			}
			count := min(remain, r.limit)
			saved := r.limit
			r.limit = count
			r.group(true)
			r.limit = saved
			for i := range count {
				r.frames[i].size = 1344
				r.record(i)[0] = byte(next + i)
			}
			next += count
			remain -= count
			return nil
		}
		read := 0
		for burst := 0; burst < 9; burst++ {
			remain = width
			for remain > 0 {
				n, err := r.read(t.Context(), c.packet, udp, slots, sizes)
				if err != nil || n <= 0 || n > width {
					t.Fatal(n, err)
				}
				for i := range n {
					if sizes[i] != 1344 || slots[i][0] != byte(read) {
						t.Fatal("invalid packet or out of order", i, n, read)
					}
					read++
				}
				fixedCheckClean(t, r)
			}
		}
		if calls != 10 || read != 9*width {
			t.Fatalf("width %d: %d kernel reads, want 10 for 9 already-ready groups (%d records)", width, calls, read)
		}
		remain = 1
		if n, err := r.read(t.Context(), c.packet, udp, slots, sizes); err != nil || n != 1 || r.readWidth(32, len(slots)) != desktopFixedWidth {
			t.Fatal("did not return to sparse reads", n, err)
		}
		c.packet.socket.cancel()
	}
}

func TestFixedLinuxSmallTail(t *testing.T) {
	c, r, udp, source := fixedTransfer(t)
	defer c.packet.socket.cancel()
	slots, sizes := fixedOutputSlots()
	for _, count := range []int{4, 2, 4, 2, 4, 1} {
		source.load = func() error {
			if r.limit != desktopFixedWidth {
				t.Fatal("short traffic allocated the bulk extension")
			}
			r.limit = count
			r.group(true)
			r.limit = desktopFixedWidth
			return nil
		}
		if n, err := r.read(t.Context(), c.packet, udp, slots, sizes); n != count || err != nil {
			t.Fatal(count, n, err)
		}
		fixedCheckClean(t, r)
	}
	if r.overflow != nil {
		t.Fatal("short packets grew the reserve")
	}
}

// Drive the actual Linux descriptor. The fifth packet can be the tail of
// the last burst or the first packet after the descriptor returned EAGAIN.
func TestFixedLinuxReadyTailSocket(t *testing.T) {
	listen := func() *net.UDPConn {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		return u
	}
	rx, tx := listen(), listen()
	local := rx.LocalAddr().(*net.UDPAddr)
	target := tx.LocalAddr().(*net.UDPAddr).AddrPort()
	c := fixedBurstSocket(t.Context(), new(fixedBurstAuthority), rx, local.AddrPort(), target)
	defer c.packet.socket.cancel()
	raw, err := rx.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	r := &desktopFixedReader{raw: raw, peer: target}
	slots := make([][]byte, desktopKernelReadWidth)
	sizes := make([]int, len(slots))
	for i := range slots {
		slots[i] = make([]byte, 65535)
	}
	calls, sent, returned := 0, 0, 0
	r.receive = func(fd uintptr) bool { calls++; return r.poll(fd) }
	var payload [1360]byte
	emit := func(count int) {
		for range count {
			payload[0] = byte(sent)
			if n, err := tx.WriteToUDP(payload[:], local); err != nil || n != len(payload) {
				t.Fatal(n, err)
			}
			sent++
		}
	}
	drain := func() {
		if err := rx.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		for returned < sent {
			n, e := r.read(t.Context(), c.packet, rx, slots, sizes)
			if n == 0 || e != nil {
				t.Fatal(n, e)
			}
			for i := range n {
				if sizes[i] != len(payload) || slots[i][0] != byte(returned) {
					t.Fatal("unexpected delivery", i, returned)
				}
				returned++
			}
		}
	}
	emit(4)
	drain()
	if err := raw.Control(func(fd uintptr) {
		if r.poll(fd) || r.errno != unix.EAGAIN {
			t.Error("empty UDP socket should return to the poller")
		}
	}); err != nil {
		t.Fatal(err)
	}
	emit(2)
	drain()
	if r.readWidth(32, len(slots)) != desktopFixedWidth {
		t.Fatal("combined packets across an idle wait")
	}
	calls = 0
	for range 32 {
		emit(6)
		drain()
	}
	if sent != returned || calls != 33 {
		t.Fatalf("32 six-record bursts needed %d reads, want 33, delivered %d/%d", calls, returned, sent)
	}
	emit(1)
	drain()
	if r.readWidth(32, len(slots)) != desktopFixedWidth {
		t.Fatal("sparse traffic stayed wide")
	}
	fixedCheckClean(t, r)
}

// The encrypted consumer accepts eight records at a time. A kernel receive
// is separate. The private reader may drain more, then it must preserve
// order and authorization on each subsequent handoff.
func TestProtectedLinuxPerPathRead(t *testing.T) {
	for _, test := range []struct {
		name    string
		options DesktopLinuxSocketOptions
		proxy   bool
		ready   int
	}{
		{"wg", DesktopLinuxSocketOptions{}, false, 15},
		{"wg-pq", DesktopLinuxSocketOptions{PQWireGuardUDP: true}, false, 18},
		{"fast", DesktopLinuxSocketOptions{AWGFastUDP: true}, false, 18},
		{"strong", DesktopLinuxSocketOptions{AWGStrongUDP: true}, false, 12},
		{"awg-pq", DesktopLinuxSocketOptions{AWGPQPressure: true}, false, 12},
		{"masked", DesktopLinuxSocketOptions{}, true, 4},
		{"h3", DesktopLinuxSocketOptions{NaiveH3UDP: true}, true, 7},
		{"layered-ss", DesktopLinuxSocketOptions{PeerOnlyBuffer: true}, false, 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			listen := func() *net.UDPConn {
				c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			rx, tx := listen(), listen()
			local := rx.LocalAddr().(*net.UDPAddr)
			target := tx.LocalAddr().(*net.UDPAddr).AddrPort()
			policy := &DesktopLinuxSocketPolicy{options: test.options}
			o := &policy.options
			o.BufferTunnelUDP, o.UnwrappedTunnelUDP = true, true
			o.PressurePeer = target
			if test.proxy {
				o.ProxyBatchPeer = target
			} else {
				o.PhysicalBatchPeer = target
			}
			if o.AWGFastUDP || o.AWGStrongUDP {
				o.BurstDataPeer = target
			}
			c := fixedBurstSocket(t.Context(), policy, rx, local.AddrPort(), target)
			p, s := c.packet, c.packet.socket
			defer s.cancel()
			policy.owner, policy.capture = s.broker.owner, s.broker.capture
			s.broker.source = policy
			policy.current.Store(true)
			policy.observed.Store(time.Now().UnixMilli())
			raw, err := rx.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			r := p.installFixedReader(raw, target)
			if err = rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			calls := 0
			r.receive = func(fd uintptr) bool { calls++; return r.poll(fd) }
			data := make([]byte, 1360)
			send := func(start, count int) {
				for i := start; i < start+count; i++ {
					data[0] = byte(i)
					if n, e := tx.WriteToUDP(data, local); e != nil || n != len(data) {
						t.Fatal(n, e)
					}
				}
			}
			dst := make([][]byte, 8)
			sizes := make([]int, len(dst))
			for i := range dst {
				dst[i] = make([]byte, 65535)
			}
			returned := 0
			read := func() {
				n, e := r.read(t.Context(), p, rx, dst, sizes)
				if n < 1 || e != nil {
					t.Fatal(n, e)
				}
				for i := range n {
					if sizes[i] != len(data) || dst[i][0] != byte(returned) {
						t.Fatalf("record %d reordered or truncated", returned)
					}
					returned++
				}
			}
			send(0, 8)
			read()
			read()
			if calls != 2 || returned != 8 {
				t.Fatal("unexpected startup read")
			}
			send(8, 20)
			read()
			held := returned - 8 + r.end - r.head
			if held != test.ready || calls != 3 {
				t.Fatalf("received %d in first bulk fetch, want %d, kernel calls %d", held, test.ready, calls)
			}
			for returned < 28 {
				read()
			}
			send(28, 1)
			read()
			if returned != 29 || r.readWidth(32, 8) != 4 {
				t.Fatal("sparse traffic remained wide")
			}
			fixedCheckClean(t, r)
		})
	}
}

// Authorization is rechecked even when the next eight datagrams have
// already left the kernel queue. They must not survive a revoked peer.
func TestFixedBudgetRevokedSuffix(t *testing.T) {
	c, r, udp, source := fixedTransfer(t)
	defer c.packet.socket.cancel()
	r.targetBytes = 24 << 10
	var packets [8][]byte
	var sizes [8]int
	for i := range packets {
		packets[i] = make([]byte, 65535)
	}
	reads := 0
	source.load = func() error {
		reads++
		r.group(true)
		for i := range r.end {
			r.frames[i].size = 1360
		}
		return nil
	}
	for _, want := range []int{4, 4, 8} {
		n, err := r.read(t.Context(), c.packet, udp, packets[:], sizes[:])
		if err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	if r.end-r.head != 10 {
		t.Fatalf("expected ten quarantined records, got %d", r.end-r.head)
	}
	s := c.packet.socket
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	for _, p := range packets {
		clear(p)
	}
	n, err := r.read(t.Context(), c.packet, udp, packets[:], sizes[:])
	if n != 0 || !errors.Is(err, net.ErrClosed) || reads != 3 {
		t.Fatal(n, err, reads)
	}
	fixedCheckClean(t, r)
	for _, p := range packets {
		if !bytes.Equal(p, make([]byte, 65535)) {
			t.Fatal("revoked bytes became visible")
		}
	}
}

func TestFixedBudgetCoalescedRead(t *testing.T) {
	c, r, udp, source := fixedTransfer(t)
	defer c.packet.socket.cancel()
	r.gro = new(desktopUDPGRO)
	r.targetBytes = 20 << 10
	source.load = func() error {
		r.group(true)
		for i := range r.end {
			r.frames[i].size = 6 * 1360
			ctl := segmentControl(unix.UDP_GRO, 4, 1360)
			copy(r.gro.control[i][:], ctl)
			r.frames[i].header.SetControllen(len(ctl))
		}
		return nil
	}
	var v [8][]byte
	var sz [8]int
	for i := range v {
		v[i] = make([]byte, 65535)
	}
	for range 3 {
		if n, err := r.read(t.Context(), c.packet, udp, v[:], sz[:]); err != nil || n != 8 {
			t.Fatal(n, err)
		}
		for _, used := range sz {
			if used != 1360 {
				t.Fatal("merged datagrams", used)
			}
		}
	}
	if got := r.readWidth(32, len(v)); got != 2 {
		t.Fatal("coalesced traffic should fit two full records in the budget", got)
	}
	fixedCheckClean(t, r)
}

// The socket's receive budget is independent of the eight-entry transmit
// vector. A complete, permitted receive can reach the tunnel in one pass.
func TestFixedBudgetPhysicalHandoff(t *testing.T) {
	for _, cfg := range []struct {
		name     string
		opt      DesktopLinuxSocketOptions
		expected int
	}{
		{"wg", DesktopLinuxSocketOptions{}, 15},
		{"wg-pq", DesktopLinuxSocketOptions{PQWireGuardUDP: true}, 18},
		{"fast", DesktopLinuxSocketOptions{AWGFastUDP: true}, 18},
		{"strong", DesktopLinuxSocketOptions{AWGStrongUDP: true}, 12},
		{"awg-pq", DesktopLinuxSocketOptions{AWGPQPressure: true}, 12},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			target := netip.MustParseAddrPort("192.0.2.1:15940")
			rx, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if e != nil {
				t.Fatal(e)
			}
			defer rx.Close()
			policy := &DesktopLinuxSocketPolicy{options: cfg.opt}
			o := &policy.options
			o.BufferTunnelUDP, o.UnwrappedTunnelUDP = true, true
			o.PressurePeer, o.PhysicalBatchPeer = target, target
			if o.AWGFastUDP || o.AWGStrongUDP {
				o.BurstDataPeer = target
			}
			c := fixedBurstSocket(t.Context(), policy, rx, rx.LocalAddr().(*net.UDPAddr).AddrPort(), target)
			p, s := c.packet, c.packet.socket
			defer s.cancel()
			policy.owner, policy.capture = s.broker.owner, s.broker.capture
			s.broker.source = policy
			policy.current.Store(true)
			policy.observed.Store(time.Now().UnixMilli())
			read := c.RouterVPNFixedDatagrams(t.Context(), c, target)
			if read == nil {
				t.Fatal("physical peer refused")
			}
			r := p.ready.(*desktopFixedReader)
			calls, submitted := 0, 0
			r.gro = nil
			r.raw = &fixedModelSource{load: func() error {
				calls++
				r.group(true)
				for i := range r.end {
					r.frames[i].size = 1360
					r.record(i)[0] = byte(submitted)
					submitted++
				}
				return nil
			}}
			dst := make([][]byte, desktopFetchLimit)
			sizes := make([]int, len(dst))
			for i := range dst {
				dst[i] = make([]byte, 65535)
			}
			if n, err := read(append(dst, dst[0]), append(sizes, 0)); err == nil || n != 0 || calls != 0 {
				t.Fatal("oversized dispatch accepted")
			}
			seen := 0
			for step, want := range []int{4, 4, cfg.expected, cfg.expected} {
				n, err := read(dst, sizes)
				if n != want || err != nil || calls != step+1 {
					t.Fatalf("physical handoff %d got %d/%d: %v", step, n, want, err)
				}
				for i := 0; i < n; i++ {
					if sizes[i] != 1360 || dst[i][0] != byte(seen) {
						t.Fatal("damaged handoff", i)
					}
					seen++
				}
			}
			fixedCheckClean(t, r)
			s.mu.Lock()
			delete(s.peers, target)
			s.mu.Unlock()
			if n, err := read(dst, sizes); err == nil || n != 0 || calls != 4 {
				t.Fatal("revocation crossed a physical read")
			}
		})
	}
}

func TestFixedSmallRecordsDoNotWiden(t *testing.T) {
	c, r, udp, model := fixedTransfer(t)
	defer c.packet.socket.cancel()
	r.targetBytes = 24 << 10
	model.load = func() error { r.group(true); return nil }
	dst := make([][]byte, 8)
	sz := make([]int, 8)
	for i := range dst {
		dst[i] = make([]byte, 65535)
	}
	for range 9 {
		if got, e := r.read(t.Context(), c.packet, udp, dst, sz); e != nil || got != 4 || len(r.overflow) > 0 {
			t.Fatalf("control-only traffic grew bulk window to %d slots: %d %v", len(r.overflow)+4, got, e)
		}
	}
}

func TestFixedBudgetSeparateSendBound(t *testing.T) {
	for _, length := range []int{9, 10, 16, 17, 18, 23, 24, 25} {
		for _, fail := range []string{"complete", "cancel", "last"} {
			c, _, _, _ := fixedTransfer(t)
			p, s := c.packet, c.packet.socket
			ctx, cancel := context.WithCancel(t.Context())
			input := make([][]byte, length)
			for i := range input {
				input[i] = []byte{0, byte(i)}
			}
			if fail == "last" {
				input[len(input)-1] = nil
			}
			sent, calls := 0, 0
			send := func(_ uintptr, v []desktopFixedMessage) (int, syscall.Errno) {
				if len(v) == 0 || len(v) > 8 {
					t.Fatal("changed transmit limit")
				}
				calls++
				for i := range v {
					if int(*v[i].header.Iov.Base) != sent {
						t.Fatal("send prefix replayed")
					}
					v[i].size = 1
					sent++
				}
				if fail == "cancel" {
					cancel()
				}
				return len(v), 0
			}
			err := p.sendPhysical(ctx, &fixedWriteModel{}, s.remote, input, 1, send)
			switch {
			case length > 24 || fail == "last":
				if err == nil || calls != 0 {
					t.Fatal("bad suffix leaked prefix")
				}
			case fail == "cancel":
				if err == nil || calls != 1 || sent == length {
					t.Fatal("cancel not observed", err, calls, sent)
				}
			default:
				if err != nil || sent != length || calls != (length+7)/8 {
					t.Fatal(length, err, sent, calls)
				}
			}
			cancel()
			s.cancel()
		}
	}
}

// Use the same protected socket setup as a Linux WG or AWG tunnel.
// The kernel stub below can see both the pre-syscall scatter list and
// each accepted record. No test peer or outstanding bytes leave loopback.
func physicalGSOTestSocket(t *testing.T, target netip.AddrPort, options DesktopLinuxSocketOptions) (*desktopSocketPacket, syscall.RawConn) {
	t.Helper()
	udp := naiveTestSocket(t)
	options.BufferTunnelUDP, options.UnwrappedTunnelUDP = true, true
	options.PressurePeer, options.PhysicalBatchPeer = target, target
	if options.AWGFastUDP || options.AWGStrongUDP {
		options.BurstDataPeer = target
	}
	policy := &DesktopLinuxSocketPolicy{options: options}
	c := fixedBurstSocket(t.Context(), policy, udp, udp.LocalAddr().(*net.UDPAddr).AddrPort(), target)
	p, s := c.packet, c.packet.socket
	t.Cleanup(s.cancel)
	policy.owner, policy.capture = s.broker.owner, s.broker.capture
	s.broker.source = policy
	policy.current.Store(true)
	policy.observed.Store(time.Now().UnixMilli())
	raw, err := udp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	p.waitWritable = policy.sendReadiness(target, raw)
	policy.prepareSendRoom(p, raw)
	if p.room == nil || c.RouterVPNFixedWriter(t.Context(), c, target) == nil {
		t.Fatal("missing fixed writer")
	}
	return p, raw
}

func TestFixedPhysicalSegmentation(t *testing.T) {
	for _, o := range []DesktopLinuxSocketOptions{{}, {AWGFastUDP: true}, {AWGStrongUDP: true}, {PQWireGuardUDP: true}, {AWGPQPressure: true}} {
		peer := netip.MustParseAddrPort("192.0.2.65:12900")
		p, raw := physicalGSOTestSocket(t, peer, o)
		payloads := [][]byte{bytes.Repeat([]byte{1}, 1410), bytes.Repeat([]byte{2}, 1410), bytes.Repeat([]byte{3}, 62), bytes.Repeat([]byte{4}, 995), bytes.Repeat([]byte{5}, 995)}
		calls := 0
		e := p.sendPhysical(t.Context(), raw, peer, payloads, 2, func(fd uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
			calls++
			if len(m) != 2 || m[0].header.Iovlen != 3 || m[1].header.Iovlen != 2 {
				t.Fatalf("missing Linux segmentation, saw %d messages", len(m))
			}
			start := 0
			for i := range m {
				h := m[i].header
				if h.Control == nil || h.Controllen != uint64(unix.CmsgSpace(2)) {
					t.Fatal("missing UDP_SEGMENT")
				}
				ctrl, data, rest, err := unix.ParseOneSocketControlMessage(unsafe.Slice(h.Control, h.Controllen))
				if err != nil || ctrl.Level != unix.SOL_UDP || ctrl.Type != unix.UDP_SEGMENT || len(data) != 2 || len(rest) != 0 || int(binary.NativeEndian.Uint16(data)) != len(payloads[start])-2 {
					t.Fatal("segment control", err)
				}
				for _, v := range unsafe.Slice(h.Iov, h.Iovlen) {
					if v.Base != &payloads[start][2] || v.Len != uint64(len(payloads[start])-2) {
						t.Fatal("moved or merged a wire record")
					}
					m[i].size += uint32(v.Len)
					start++
				}
			}
			return len(m), 0
		})
		if e != nil || calls != 1 {
			t.Fatal("submit", e, calls)
		}
	}
}

func TestFixedSegmentedSuffix(t *testing.T) {
	for _, test := range []struct {
		name      string
		rejection syscall.Errno
	}{
		{"partial", 0}, {"no-checksum", unix.EIO}, {"path-mtu", unix.EINVAL}, {"protocol", unix.ENOPROTOOPT},
		{"oversize", unix.EMSGSIZE}, {"unsupported", unix.EOPNOTSUPP}, {"again", unix.EAGAIN},
		{"interrupt", unix.EINTR}, {"busy", unix.ENOBUFS}, {"revoked", 0}, {"short", 0}, {"invalid", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			peer := netip.MustParseAddrPort("192.0.2.80:9988")
			p, raw := physicalGSOTestSocket(t, peer, DesktopLinuxSocketOptions{AWGPQPressure: true})
			parts := make([][]byte, 8)
			for i, size := range []int{83, 83, 82, 1338, 1338, 1011, 1054, 1054} {
				parts[i] = bytes.Repeat([]byte{byte(i)}, size)
			}
			if test.name == "invalid" {
				parts[7] = nil
			}
			calls, received := 0, 0
			send := func(fd uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
				calls++
				if calls > 5 {
					t.Fatal("unexpected retry")
				}
				accept := len(m)
				switch calls {
				case 1:
					if len(m) != 3 || m[0].header.Iovlen != 3 {
						t.Fatal("unsegmented prefix", len(m))
					}
					accept = 1
				case 2:
					if len(m) != 2 || *m[0].header.Iov.Base != 3 {
						t.Fatal("wrong suffix")
					}
					if test.rejection != 0 {
						return -1, test.rejection
					}
				case 3:
					if test.rejection == unix.EAGAIN || test.rejection == unix.EINTR {
						if len(m) != 2 {
							t.Fatal("readiness disabled offload")
						}
					} else {
						if len(m) != 5 {
							t.Fatal("unsupported grouping not removed")
						}
						for _, s := range m {
							if s.header.Iovlen != 1 || s.header.Control != nil || s.header.Controllen != 0 {
								t.Fatal("stale control on fallback")
							}
						}
					}
				}
				for i := range m[:accept] {
					h := &m[i].header
					for _, v := range unsafe.Slice(h.Iov, h.Iovlen) {
						if received >= len(parts) || *v.Base != byte(received) || v.Len != uint64(len(parts[received])) {
							t.Fatal("omitted or replayed segment", received)
						}
						m[i].size += uint32(v.Len)
						received++
					}
				}
				if test.name == "revoked" {
					p.socket.mu.Lock()
					delete(p.socket.peers, peer)
					p.socket.mu.Unlock()
				}
				if test.name == "short" {
					m[0].size--
				}
				return accept, 0
			}
			if test.rejection == unix.EAGAIN {
				// This stub reports EAGAIN without filling the socket. A
				// real edge-triggered poller may then have no wakeup.
				raw = &fixedWriteModel{}
			}
			err := p.sendPhysical(t.Context(), raw, peer, parts, 0, send)
			switch test.name {
			case "invalid":
				if calls != 0 || err == nil {
					t.Fatal(calls, err)
				}
			case "revoked":
				if calls != 1 || received != 3 || !errors.Is(err, net.ErrClosed) {
					t.Fatal(calls, received, err)
				}
			case "short":
				if calls != 1 || received != 3 || !errors.Is(err, io.ErrShortWrite) {
					t.Fatal(calls, received, err)
				}
			case "busy":
				if calls != 2 || received != 3 || !errors.Is(err, unix.ENOBUFS) {
					t.Fatal(calls, received, err)
				}
			default:
				if err != nil || received != 8 {
					t.Fatal("suffix", calls, received, err)
				}
			}
		})
	}
}

func TestFixedPhysicalKernelSegments(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			listen := func() *net.UDPConn {
				c, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr)})
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { _ = c.Close() })
				if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				return c
			}
			tx, rx := listen(), listen()
			src, dst := tx.LocalAddr().(*net.UDPAddr).AddrPort(), rx.LocalAddr().(*net.UDPAddr).AddrPort()
			raw, e := tx.SyscallConn()
			if e != nil {
				t.Fatal(e)
			}
			c := fixedBurstSocket(t.Context(), new(fixedBurstAuthority), tx, src, dst)
			p := c.packet
			t.Cleanup(p.socket.cancel)
			p.room = &desktopSendRoom{available: func() int { return 8 }}
			p.room.segment.Store(true)
			input := make([][]byte, 24)
			for i := range input {
				size := 1312
				if i%8 == 3 {
					size = 107
				}
				input[i] = bytes.Repeat([]byte{byte(12 + i)}, size+2)
			}
			calls := 0
			err := p.sendPhysical(t.Context(), raw, dst, input, 2, func(fd uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
				calls++
				if len(m) != 2 || m[0].header.Iovlen != 4 || m[1].header.Iovlen != 4 {
					t.Fatal("missing segmentation on Linux", len(m))
				}
				return desktopSendMMsg(fd, m)
			})
			if err != nil || calls != 3 {
				t.Fatal("submission", err, calls)
			}
			var out [2048]byte
			for index, packet := range input {
				n, peer, e := rx.ReadFromUDPAddrPort(out[:])
				if e != nil || peer != src || !bytes.Equal(out[:n], packet[2:]) {
					t.Fatal("bad delivery", index, n, peer, e)
				}
			}
			if err := rx.SetReadDeadline(time.Now().Add(8 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, _, e = rx.ReadFromUDPAddrPort(out[:]); !errors.Is(e, os.ErrDeadlineExceeded) {
				t.Fatal("duplicate suffix", e)
			}
		})
	}
}

// A per-path fetch target is not a packet boundary. Like the original
// Linux bind, finish a GRO record that is already in hand when the
// caller can take it. A short final segment must stay a short segment.
func TestCompleteCapturedGRORecord(t *testing.T) {
	for _, budget := range []int{16 << 10, 20 << 10, 24 << 10} {
		c, r, udp, source := fixedTransfer(t)
		defer c.packet.socket.cancel()
		r.gro = new(desktopUDPGRO)
		r.targetBytes = budget
		native := int(budget/1360) + 2
		reads := 0
		source.load = func() error {
			reads++
			r.limit = 2
			r.group(true)
			r.frames[0].size = uint32((native-1)*1360 + 53)
			r.frames[1].size = 97
			for k := 0; k < native; k++ {
				r.record(0)[1360*k] = byte(k + 1)
			}
			r.record(1)[0] = 222
			ctl := segmentControl(unix.UDP_GRO, 4, 1360)
			copy(r.gro.control[0][:], ctl)
			r.frames[0].header.SetControllen(len(ctl))
			r.frames[1].header.SetControllen(0)
			return nil
		}
		var out [desktopFetchLimit][]byte
		var sizes [desktopFetchLimit]int
		for k := range out {
			out[k] = make([]byte, 65535)
		}
		n, e := r.read(t.Context(), c.packet, udp, out[:], sizes[:])
		if e != nil || n != native || reads != 1 {
			t.Fatalf("cut a received GRO record at the byte target: budget=%d n=%d want=%d reads=%d err=%v", budget, n, native, reads, e)
		}
		for k := range n {
			expected := 1360
			if k == n-1 {
				expected = 53
			}
			if sizes[k] != expected || out[k][0] != byte(k+1) {
				t.Fatal("wrong record", k, sizes[k])
			}
		}
		if n, e = r.read(t.Context(), c.packet, udp, out[:], sizes[:]); e != nil || n != 1 || reads != 1 || sizes[0] != 97 || out[0][0] != 222 {
			t.Fatal("read past the next boundary", n, reads, e)
		}
		fixedCheckClean(t, r)
	}
}

func TestDesktopNativeSocketBudgets(t *testing.T) {
	peer := netip.MustParseAddrPort("192.0.2.11:8443")
	tunnel := DesktopLinuxSocketOptions{BufferTunnelUDP: true, UnwrappedTunnelUDP: true, NativePacketTunnel: true, PressurePeer: peer, PhysicalBatchPeer: peer}
	quic := DesktopLinuxSocketOptions{BufferTunnelUDP: true, UnwrappedTunnelUDP: true, NativeQUICSocket: true, PressurePeer: peer, ProxyBatchPeer: peer}
	for _, o := range []DesktopLinuxSocketOptions{tunnel, quic} {
		want := 7 << 20
		if o.NativeQUICSocket {
			want = 8 << 20
		}
		if o.nativeSocketRequest(peer) != want {
			t.Fatal("standalone grant not carried through")
		}
		if o.nativeSocketRequest(netip.MustParseAddrPort("192.0.2.11:8444")) != 0 {
			t.Fatal("grant crossed peers")
		}
		for _, bad := range []string{"proxy", "dns", "direct-aes", "unverified", "other", "not-tunnel", "browser", "two-roles", "off"} {
			copy := o
			switch bad {
			case "proxy":
				copy.ProxyBatchPeer = peer
				copy.PhysicalBatchPeer = peer
			case "dns":
				copy.PressurePeer = netip.MustParseAddrPort("192.0.2.11:53")
				copy.ProxyBatchPeer = copy.PressurePeer
				copy.PhysicalBatchPeer = copy.PressurePeer
			case "direct-aes":
				copy.PeakDirectUDP = true
			case "unverified":
				copy.NativePacketTunnel = false
				copy.NativeQUICSocket = false
			case "other":
				copy.PressurePeer = netip.AddrPort{}
			case "not-tunnel":
				copy.UnwrappedTunnelUDP = false
			case "browser":
				copy.NaiveH3UDP = true
			case "two-roles":
				copy.NativePacketTunnel = true
				copy.NativeQUICSocket = true
			case "off":
				copy.HostProtectionOff = true
			}
			if copy.nativeSocketRequest(peer) != 0 {
				t.Fatal("unexpected authority", bad)
			}
		}
	}
	udp := naiveTestSocket(t)
	raw, err := udp.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if e := raw.Control(func(fd uintptr) {
		f := int(fd)
		size, err := unix.GetsockoptInt(f, unix.SOL_SOCKET, unix.SO_SNDBUF)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []int{-1, 0, 512, 1 << 20, 1 << 29} {
			if growNativeSend(f, size, bad) {
				t.Fatal("unexpected request")
			}
		}
		if growNativeSend(f, size+1, 7<<20) || growNativeSend(f, 16<<20, 7<<20) {
			t.Fatal("invalid or changed grant")
		}
		actual, e := unix.GetsockoptInt(f, unix.SOL_SOCKET, unix.SO_SNDBUF)
		if e != nil || actual != size {
			t.Fatal("unexpected resize", actual, e)
		}
	}); e != nil {
		t.Fatal(e)
	}
}

func TestDesktopQUICGrantLifetime(t *testing.T) {
	tx := naiveTestSocket(t)
	peer := netip.MustParseAddrPort("192.0.2.21:4443")
	c, policy := naiveTestReceiver(t, tx, peer)
	if c.RouterVPNQUICSegments(c) != nil {
		t.Fatal("Naive acquired the Hysteria2 writer")
	}
	policy.options.NaiveH3UDP = false
	policy.options.NativeQUICSocket = true
	if c.RouterVPNQUICSegments(tx) != nil {
		t.Fatal("foreign handle")
	}
	if _, leaked := any(c).(syscall.Conn); leaked {
		t.Fatal("raw socket exposed")
	}
	t.Setenv("QUIC_GO_DISABLE_GSO", "true")
	if c.RouterVPNQUICSegments(c) != nil {
		t.Fatal("ignored disabled offload")
	}
	t.Setenv("QUIC_GO_DISABLE_GSO", "false")
	if c.packet.ready == nil {
		t.Fatal("missing protected reader")
	}
	send := c.RouterVPNQUICSegments(c)
	if send == nil {
		t.Fatal("eligible writer missing")
	}
	for _, v := range [][]byte{nil, make([]byte, 65508), make([]byte, 65)} {
		if n, e := send(v, 1); n != 0 || !errors.Is(e, os.ErrInvalid) {
			t.Fatal("unbounded group", n, e)
		}
	}
	c.packet.room = nil
	c.packet.waitWritable = func() error {
		s := c.packet.socket
		s.mu.Lock()
		delete(s.peers, peer)
		s.mu.Unlock()
		return nil
	}
	if n, e := send(make([]byte, 2520), 1260); n != 0 || !errors.Is(e, net.ErrClosed) {
		t.Fatal("grant lost during readiness", n, e)
	}
	if c.RouterVPNQUICSegments(c) != nil {
		t.Fatal("reacquired expired authorization")
	}
}

// The native bind can hand off one GSO message containing a complete
// physical batch. The eight-message bound still applies to scalar sends.
func TestFixedOriginalSendGroup(t *testing.T) {
	for _, n := range []int{9, 16, 17, 24} {
		for _, kind := range []string{"whole", "short-tail", "denied", "lost-support", "cancelled", "short-write", "mixed"} {
			dst := netip.MustParseAddrPort("192.0.2.65:12900")
			p, raw := physicalGSOTestSocket(t, dst, DesktopLinuxSocketOptions{NativePacketTunnel: true})
			if !p.room.segment.Load() {
				t.Fatal("missing Linux segmentation")
			}
			input := make([][]byte, n)
			for i := range input {
				input[i] = bytes.Repeat([]byte{byte(i)}, 1440)
			}
			if kind == "short-tail" {
				input[n-1] = input[n-1][:98]
			}
			if kind == "mixed" {
				input[2] = input[2][:64]
			}
			ctx, cancel := context.WithCancel(t.Context())
			calls, delivered := 0, 0
			wait := p.waitWritable
			if kind == "lost-support" {
				p.room.available = func() int { return 0 }
				p.waitWritable = func() error { p.room.segment.Store(false); return wait() }
			}
			e := p.sendPhysical(ctx, raw, dst, input, 16, func(fd uintptr, v []desktopFixedMessage) (int, syscall.Errno) {
				calls++
				if calls > 5 || len(v) == 0 || len(v) > 8 {
					t.Fatal("wrong message bound", n, kind, len(v))
				}
				if calls == 1 && kind != "mixed" && kind != "lost-support" {
					if len(v) != 1 || int(v[0].header.Iovlen) != n || v[0].header.Control == nil {
						t.Fatalf("split native send of %d packets at %d", n, v[0].header.Iovlen)
					}
					switch kind {
					case "denied":
						return 0, unix.EIO
					case "cancelled":
						cancel()
						return 0, unix.EAGAIN
					case "short-write":
						v[0].size = 1
						return 1, 0
					}
				}
				for i := range v {
					h := v[i].header
					if (kind == "denied" || kind == "lost-support") && (h.Iovlen != 1 || h.Control != nil) {
						t.Fatal("scalar fallback was not used")
					}
					for _, vec := range unsafe.Slice(h.Iov, h.Iovlen) {
						if delivered >= len(input) || vec.Base != &input[delivered][16] || vec.Len != uint64(len(input[delivered])-16) {
							t.Fatal("changed or duplicated payload", delivered)
						}
						v[i].size += uint32(vec.Len)
						delivered++
					}
				}
				return len(v), 0
			})
			cancel()
			switch kind {
			case "cancelled":
				if !errors.Is(e, net.ErrClosed) || calls != 1 || delivered != 0 {
					t.Fatal("cancellation replay", e, calls)
				}
			case "short-write":
				if !errors.Is(e, io.ErrShortWrite) || calls != 1 {
					t.Fatal("short write replay", e, calls)
				}
			default:
				if e != nil || delivered != n {
					t.Fatal(kind, e, delivered)
				}
			}
		}
	}
}

func TestFixedNativeScatterLinux(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			listen := func() *net.UDPConn {
				s, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr)})
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { s.Close() })
				if e = s.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
					t.Fatal(e)
				}
				return s
			}
			tx, rx := listen(), listen()
			src, dst := tx.LocalAddr().(*net.UDPAddr).AddrPort(), rx.LocalAddr().(*net.UDPAddr).AddrPort()
			raw, err := tx.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			c := fixedBurstSocket(t.Context(), new(fixedBurstAuthority), tx, src, dst)
			t.Cleanup(c.packet.socket.cancel)
			p := c.packet
			p.room = &desktopSendRoom{available: func() int { return 8 }}
			p.room.segment.Store(true)
			in := make([][]byte, desktopFetchLimit)
			for i := range in {
				n := 1424
				if i == len(in)-1 {
					n = 107
				}
				in[i] = bytes.Repeat([]byte{byte(i + 7)}, n+16)
			}
			calls := 0
			if e := p.sendPhysical(t.Context(), raw, dst, in, 16, func(fd uintptr, group []desktopFixedMessage) (int, syscall.Errno) {
				calls++
				if len(group) != 1 || int(group[0].header.Iovlen) != len(in) {
					t.Fatal("split the original scatter list")
				}
				return desktopSendMMsg(fd, group)
			}); e != nil || calls != 1 {
				t.Fatal("kernel submission", e, calls)
			}
			var buf [1500]byte
			for i, pkt := range in {
				n, peer, e := rx.ReadFromUDPAddrPort(buf[:])
				if e != nil || peer != src || !bytes.Equal(pkt[16:], buf[:n]) {
					t.Fatal(i, peer, e, n)
				}
			}
		})
	}
}

func TestReadySingleSubmissionAccounting(t *testing.T) {
	reads := 0
	available := 24
	q := &desktopSendRoom{available: func() int { reads++; return available }}
	if !q.reserve(1, 100) || q.slots != 7 || reads != 1 {
		t.Fatal("scalar allowance was extended")
	}
	q.finish()
	if !q.reserve(24, 1500) || q.slots != 0 || reads != 2 {
		t.Fatal("single native group lost measured capacity")
	}
	q.finish()
	available = 23
	if q.reserve(24, 1500) || reads != 3 || q.slots != 0 {
		t.Fatal("unavailable group was reserved")
	}
	q.finish()
	available = 2000
	if !q.reserve(9, 1320) || q.slots != 0 || reads != 4 {
		t.Fatal("extra capacity leaked to another call")
	}
	if q.reserve(2, 64) {
		t.Fatal("overlapping call used a shared grant")
	}
	q.finish()
	q.finish()
}

func TestDesktopQUICReceiveAuthority(t *testing.T) {
	up := naiveTestSocket(t)
	peer := netip.MustParseAddrPort("192.0.2.21:4443")
	c, policy := naiveTestReceiver(t, up, peer)
	v, ok := any(c).(interface {
		RouterVPNQUICReadBatch(net.Conn) (func([][]byte, []int) (int, error), func() error)
	})
	if !ok {
		t.Fatal("protected QUIC reader missing")
	}
	if r, h := v.RouterVPNQUICReadBatch(c); r != nil || h != nil {
		t.Fatal("Naive entered QUIC reader")
	}
	policy.options.NaiveH3UDP = false
	policy.options.NativeQUICSocket = true
	if r, h := v.RouterVPNQUICReadBatch(up); r != nil || h != nil {
		t.Fatal("foreign owner allowed")
	}
	r := c.packet.ready.(*desktopFixedReader)
	if r.gro == nil {
		r.gro = new(desktopUDPGRO)
	}
	get, check := v.RouterVPNQUICReadBatch(c)
	if get == nil || check == nil || check() != nil {
		t.Fatal("no eligible fixed socket")
	}
	out := make([][]byte, 8)
	sizes := make([]int, len(out))
	for i := range out {
		out[i] = make([]byte, 1460)
	}
	if n, e := get(out, sizes[:2]); n != 0 || !errors.Is(e, io.ErrShortBuffer) {
		t.Fatal("short sizes consumed data")
	}
	k := new(fixedModelSource)
	k.load = func() error {
		r.group(true)
		for i := range r.end {
			r.frames[i].header.SetControllen(0)
		}
		return nil
	}
	r.raw = k
	if n, e := get(out, sizes); n != 4 || e != nil {
		t.Fatal(n, e)
	}
	for i := range 4 {
		if sizes[i] != 3 || out[i][1] != byte(i) {
			t.Fatal("order", i)
		}
	}
	s := c.packet.socket
	s.mu.Lock()
	s.readUntil = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if !errors.Is(check(), os.ErrDeadlineExceeded) {
		t.Fatal("expired deadline hidden")
	}
	s.mu.Lock()
	s.readUntil = time.Time{}
	delete(s.peers, peer)
	s.mu.Unlock()
	if !errors.Is(check(), net.ErrClosed) {
		t.Fatal("revoked held suffix")
	}
	if n, e := get(out, sizes); n != 0 || !errors.Is(e, net.ErrClosed) {
		t.Fatal(n, e)
	}
	if fresh, h := v.RouterVPNQUICReadBatch(c); fresh != nil || h != nil {
		t.Fatal("revoked reader rebound")
	}
}

// The raw SS role already owns at most eight authenticated records. Giving
// them to the existing Linux segmentation writer must not grant it a larger
// read or write vector, a larger socket buffer, or a second destination.
func TestFixedLayeredSegmentation(t *testing.T) {
	peer := netip.MustParseAddrPort("192.0.2.65:12900")
	p, raw := physicalGSOTestSocket(t, peer, DesktopLinuxSocketOptions{PeerOnlyBuffer: true})
	o := p.socket.broker.policy.(*DesktopLinuxSocketPolicy).options
	if o.nativeSocketRequest(peer) != 0 || o.receiveTarget(peer) != 0 {
		t.Fatal("layered grant changed")
	}
	if !p.room.segment.Load() {
		t.Fatal("ready SS wire records missed Linux segmentation")
	}
	for _, change := range []func(*DesktopLinuxSocketOptions){
		func(o *DesktopLinuxSocketOptions) { o.PhysicalBatchPeer = netip.AddrPort{} },
		func(o *DesktopLinuxSocketOptions) { o.PressurePeer = netip.AddrPort{} },
		func(o *DesktopLinuxSocketOptions) { o.ProxyBatchPeer = peer },
		func(o *DesktopLinuxSocketOptions) { o.BurstDataPeer = peer },
		func(o *DesktopLinuxSocketOptions) { o.NativePacketTunnel = true },
		func(o *DesktopLinuxSocketOptions) { o.NativeQUICSocket = true },
		func(o *DesktopLinuxSocketOptions) { o.PeakDirectUDP = true },
		func(o *DesktopLinuxSocketOptions) { o.AWGFastUDP = true },
		func(o *DesktopLinuxSocketOptions) { o.AWGStrongUDP = true },
		func(o *DesktopLinuxSocketOptions) { o.AWGPQPressure = true },
		func(o *DesktopLinuxSocketOptions) { o.PQWireGuardUDP = true },
		func(o *DesktopLinuxSocketOptions) { o.HostProtectionOff = true },
		func(o *DesktopLinuxSocketOptions) { o.UnwrappedTunnelUDP = false },
		func(o *DesktopLinuxSocketOptions) { o.BufferTunnelUDP = false },
		func(o *DesktopLinuxSocketOptions) { o.NaiveH3UDP = true },
	} {
		copy := o
		change(&copy)
		if copy.fixedSegmentation(peer) {
			t.Fatal("non-packet path obtained a segmentation grant")
		}
	}
	for _, port := range []uint16{0, 53, 853} {
		copy := o
		target := netip.AddrPortFrom(peer.Addr(), port)
		copy.PressurePeer, copy.PhysicalBatchPeer = target, target
		if copy.fixedSegmentation(target) {
			t.Fatal("unrelated target obtained batching", port)
		}
	}
	frames := make([][]byte, 8)
	for i := range frames {
		frames[i] = bytes.Repeat([]byte{byte(i + 1)}, 1330)
	}
	frames[7] = frames[7][:166]
	calls := 0
	err := p.sendPhysical(t.Context(), raw, peer, frames, 0, func(_ uintptr, m []desktopFixedMessage) (int, syscall.Errno) {
		calls++
		if calls == 2 {
			if len(m) != 8 {
				t.Fatal("dropped suffix", len(m))
			}
			for i := range frames {
				h := m[i].header
				m[i].size = uint32(h.Iov.Len)
				if h.Control != nil || h.Iovlen != 1 || h.Iov.Base != &frames[i][0] || int(h.Iov.Len) != len(frames[i]) {
					t.Fatal("changed wire record", i)
				}
			}
			return len(m), 0
		}
		if len(m) != 1 || m[0].header.Iovlen != 8 || m[0].header.Control == nil {
			t.Fatal("wire batch split")
		}
		// A failed first submission did not consume any packets. The scalar
		// kernel fallback must own the complete unsent suffix, once.
		return -1, unix.EINVAL
	})
	if calls != 2 || err != nil || p.room.segment.Load() {
		t.Fatal("failed to fall back", calls, err)
	}
}

func TestDesktopQUICReceiveWholeRecord(t *testing.T) {
	up := naiveTestSocket(t)
	peer := netip.MustParseAddrPort("192.0.2.21:4443")
	c, policy := naiveTestReceiver(t, up, peer)
	defer c.packet.socket.cancel()
	slots := func(exact net.Conn) int {
		if owner, ok := any(c).(interface{ RouterVPNQUICReadSlots(net.Conn) int }); ok {
			return owner.RouterVPNQUICReadSlots(exact)
		}
		return desktopKernelReadWidth
	}
	if slots(c) > desktopKernelReadWidth {
		t.Fatal("Naive borrowed a QUIC group")
	}
	policy.options.NaiveH3UDP = false
	policy.options.NativeQUICSocket = true
	r := c.packet.ready.(*desktopFixedReader)
	r.gro = new(desktopUDPGRO)
	r.targetBytes = policy.options.receiveTarget(peer)
	if slots(up) > desktopKernelReadWidth {
		t.Fatal("foreign socket acquired a group")
	}
	read, current := c.RouterVPNQUICReadBatch(c)
	if read == nil || current == nil || current() != nil {
		t.Fatal("missing original QUIC admission")
	}
	var bufs [desktopFetchLimit][]byte
	var sizes [desktopFetchLimit]int
	for i := range bufs {
		bufs[i] = make([]byte, 1452)
	}
	source := new(fixedModelSource)
	r.raw = source
	total := 11
	calls := 0
	source.load = func() error {
		calls++
		r.limit = 2
		r.group(true)
		r.frames[0].size = uint32((total-1)*1344 + 91)
		r.frames[1].size = 20
		for i := 0; i < total; i++ {
			r.record(0)[i*1344] = byte(i + 1)
		}
		r.record(1)[0] = 191
		ctl := segmentControl(unix.UDP_GRO, 4, 1344)
		copy(r.gro.control[0][:], ctl)
		r.frames[0].header.SetControllen(len(ctl))
		r.frames[1].header.SetControllen(0)
		return nil
	}
	width := slots(c)
	n, e := read(bufs[:width], sizes[:width])
	if n != total || e != nil || calls != 1 {
		t.Fatalf("incomplete authenticated envelope: n=%d err=%v calls=%d", n, e, calls)
	}
	for i := range n {
		expected := 1344
		if i == n-1 {
			expected = 91
		}
		if bufs[i][0] != byte(i+1) || sizes[i] != expected {
			t.Fatal("changed record boundary", i)
		}
	}
	n, e = read(bufs[:width], sizes[:width])
	if n != 1 || e != nil || sizes[0] != 20 || bufs[0][0] != 191 || calls != 1 {
		t.Fatal("consumed another record while completing a suffix")
	}
	total = 29
	n, e = read(bufs[:width], sizes[:width])
	if n != desktopFetchLimit || e != nil || calls != 2 {
		t.Fatal("wide envelope exceeded slot ceiling")
	}
	n, e = read(bufs[:width], sizes[:width])
	if n != 6 || e != nil || calls != 2 || sizes[4] != 91 || bufs[0][0] != 25 || bufs[5][0] != 191 {
		t.Fatal("split tail lost its order")
	}
	s := c.packet.socket
	s.mu.Lock()
	delete(s.peers, peer)
	s.mu.Unlock()
	if current() == nil || slots(c) > desktopKernelReadWidth {
		t.Fatal("revoked owner kept its receive grant")
	}
}

// Bare Linux WG/AWG can return two coalesced kernel records in one
// receive. A large first record used to collapse the next receive to a
// single slot even when both records were ready and fit in the bind.
func TestFixedProtectedGROPair(t *testing.T) {
	for _, tt := range []struct {
		name                  string
		budget, first, second int
	}{
		{"strong", 16 << 10, 7, 7}, {"wg", 20 << 10, 12, 12}, {"fast", 24 << 10, 12, 12},
		{"strong-large", 16 << 10, 16, 8}, {"wg-large", 20 << 10, 16, 8}, {"fast-large", 24 << 10, 18, 6},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, r, udp, source := fixedTransfer(t)
			defer c.packet.socket.cancel()
			r.gro = new(desktopUDPGRO)
			r.targetBytes = tt.budget
			var out [desktopFetchLimit][]byte
			var sizes [desktopFetchLimit]int
			for i := range out {
				out[i] = make([]byte, 65535)
			}
			reads := 0
			const stride = 1408
			source.load = func() error {
				reads++
				if r.limit < 2 {
					t.Fatal("split an available native pair at the socket")
				}
				r.limit = 2
				r.group(true)
				for i, n := range []int{tt.first, tt.second} {
					size := n * stride
					if i == 1 {
						size -= 37
					}
					r.frames[i].size = uint32(size)
					ctl := segmentControl(unix.UDP_GRO, 4, stride)
					copy(r.gro.control[i][:], ctl)
					r.frames[i].header.SetControllen(len(ctl))
					for j := range n {
						r.record(i)[j*stride] = byte(i*32 + j + 1)
					}
				}
				return nil
			}
			for pass := 1; pass <= 2; pass++ {
				n, e := r.read(t.Context(), c.packet, udp, out[:], sizes[:])
				if e != nil || n != tt.first+tt.second || reads != pass {
					t.Fatalf("split an available native pair at delivery: n=%d reads=%d err=%v", n, reads, e)
				}
				for i := range n {
					want, sz := i+1, stride
					if i >= tt.first {
						want += 32 - tt.first
					}
					if i == n-1 {
						sz -= 37
					}
					if sizes[i] != sz || out[i][0] != byte(want) {
						t.Fatal("corrupt datagram", i)
					}
				}
				if r.readWidth(1, len(out)) != 1 || r.readWidth(32, 1) != 1 {
					t.Fatal("crossed a caller or peer limit")
				}
				fixedCheckClean(t, r)
			}
		})
	}
}

// Neither a short caller, another protocol's slot count nor a datagram
// from a different remote may extend a physical delivery.
func TestFixedGROPairBoundaries(t *testing.T) {
	for _, kind := range []string{"other-owner", "foreign", "no-room", "standalone", "revoked", "partial-last"} {
		t.Run(kind, func(t *testing.T) {
			c, r, u, src := fixedTransfer(t)
			defer c.packet.socket.cancel()
			r.gro = new(desktopUDPGRO)
			r.targetBytes = 16 << 10
			const stride = 1408
			first, second, width := 16, 8, desktopFetchLimit
			switch kind {
			case "other-owner":
				first, second, width = 12, 4, 16
			case "no-room":
				second = 9
			case "standalone":
				second = 1
			}
			reads := 0
			src.load = func() error {
				reads++
				if reads > 1 {
					t.Fatal("unexpected new read")
				}
				r.limit = 2
				r.group(true)
				for i, n := range []int{first, second} {
					r.frames[i].size = uint32(n * stride)
					if n == 1 {
						r.frames[i].header.SetControllen(0)
						continue
					}
					ctl := segmentControl(unix.UDP_GRO, 4, stride)
					copy(r.gro.control[i][:], ctl)
					r.frames[i].header.SetControllen(len(ctl))
				}
				if kind == "foreign" {
					binary.BigEndian.PutUint16(r.names[1][2:4], r.peer.Port()+1)
				}
				if kind == "revoked" {
					c.packet.socket.cancel()
				}
				if kind == "partial-last" {
					r.frames[1].size -= stride - 1
				}
				return nil
			}
			var out [desktopFetchLimit][]byte
			var sizes [desktopFetchLimit]int
			for i := range out {
				out[i] = make([]byte, 65535)
			}
			read := func() (int, error) { return r.read(t.Context(), c.packet, u, out[:width], sizes[:]) }
			n, e := read()
			if kind == "revoked" {
				if n != 0 || !errors.Is(e, net.ErrClosed) {
					t.Fatal("late delivery", n, e)
				}
				for i := range out {
					if sizes[i] != 0 || out[i][0] != 0 {
						t.Fatal("published revoked record")
					}
				}
			} else if kind == "partial-last" {
				if e != nil || n != first+second || sizes[n-1] != 1 {
					t.Fatal("lost short tail", n, e)
				}
			} else {
				if e != nil || n != first {
					t.Fatal("crossed boundary", n, e)
				}
				if kind != "foreign" {
					if n, e = read(); n != second || e != nil {
						t.Fatal("lost deferred suffix", n, e)
					}
				}
			}
			if r.readWidth(32, desktopKernelReadWidth) != 1 && kind != "revoked" && kind != "foreign" {
				t.Fatal("widened non-tunnel read")
			}
			fixedCheckClean(t, r)
		})
	}
}

// The old connected QUIC dialer owns the real UDP socket. The protected
// reader must enforce the same packet boundary on the descriptor it owns.
func TestDesktopQUICPathMTU(t *testing.T) {
	for _, family := range []string{"udp4", "udp6"} {
		t.Run(family, func(t *testing.T) {
			local, remote := "127.0.0.1", "192.0.2.56:443"
			level, opt := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER
			if family == "udp6" {
				local, remote = "::1", "[2001:db8::56]:443"
				level, opt = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER
			}
			up, err := net.ListenUDP(family, &net.UDPAddr{IP: net.ParseIP(local)})
			if err != nil {
				t.Fatal(err)
			}
			defer up.Close()
			peer := netip.MustParseAddrPort(remote)
			c, policy := naiveTestReceiver(t, up, peer)
			raw, err := up.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			mode := func(want int) int {
				t.Helper()
				var got int
				var sockErr error
				if err := raw.Control(func(fd uintptr) {
					if want >= 0 {
						sockErr = unix.SetsockoptInt(int(fd), level, opt, want)
						if sockErr != nil {
							return
						}
					}
					got, sockErr = unix.GetsockoptInt(int(fd), level, opt)
				}); err != nil || sockErr != nil {
					t.Fatal(err, sockErr)
				}
				return got
			}
			check := func(conn net.Conn, support, owned bool, setting int) {
				t.Helper()
				actual, handled := c.RouterVPNQUICPathMTU(conn)
				if actual != support || handled != owned || mode(-1) != setting {
					t.Fatalf("support=%v ownership=%v mode=%d", actual, handled, mode(-1))
				}
			}
			mode(unix.IP_PMTUDISC_WANT)
			check(c, false, false, unix.IP_PMTUDISC_WANT) // Naive has a separate owner.
			policy.options.NaiveH3UDP = false
			policy.options.NativeQUICSocket = true
			check(up, false, false, unix.IP_PMTUDISC_WANT)
			policy.options.HostProtectionOff = true
			check(c, false, false, unix.IP_PMTUDISC_WANT)
			policy.options.HostProtectionOff = false
			for _, m := range []int{unix.IP_PMTUDISC_DO, unix.IP_PMTUDISC_DONT, unix.IP_PMTUDISC_PROBE} {
				mode(m)
				check(c, m != unix.IP_PMTUDISC_DONT, true, m)
			}
			mode(unix.IP_PMTUDISC_WANT)
			check(c, true, true, unix.IP_PMTUDISC_PROBE)
			check(c, true, true, unix.IP_PMTUDISC_PROBE)
			mode(unix.IP_PMTUDISC_WANT)
			s := c.packet.socket
			s.mu.Lock()
			delete(s.peers, peer)
			s.mu.Unlock()
			check(c, false, false, unix.IP_PMTUDISC_WANT)
		})
	}
}

// When two QUIC groups are already queued, the listener has room for
// both even though a batch of individual datagrams is still limited to
// eight. The previous read must not strand the second group in Linux.
func TestDesktopQUICCoalescedGroups(t *testing.T) {
	for _, name := range []string{"hysteria", "naive-h3"} {
		t.Run(name, func(t *testing.T) {
			rx, tx := naiveTestSocket(t), naiveTestSocket(t)
			peer := tx.LocalAddr().(*net.UDPAddr).AddrPort()
			c, policy := naiveTestReceiver(t, rx, peer)
			r := c.packet.ready.(*desktopFixedReader)
			if r.gro == nil {
				t.Skip("Linux UDP GRO unavailable")
			}
			var sink *desktopNaiveSink
			var receiver *net.UnixConn
			if name == "naive-h3" {
				left, right := naiveLocalPair(t, unix.SOCK_DGRAM)
				receiver = right
				raw, err := left.SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				sink = &desktopNaiveSink{pipe: left, raw: raw, live: func() bool { return c.packet.socket.allowed(peer) }}
			} else {
				policy.options.NaiveH3UDP = false
				policy.options.NativeQUICSocket = true
				r.targetBytes = policy.options.receiveTarget(peer)
			}
			var out [desktopFetchLimit][]byte
			var sizes [desktopFetchLimit]int
			for i := range out {
				out[i] = make([]byte, 1452)
			}
			const stride = 1376
			// Train the existing per-peer budget, then queue two complete
			// groups. The final datagram in each group is intentionally short.
			send := func(first int) {
				data := make([]byte, 8*stride-37)
				for i := range data {
					data[i] = byte(first + i/stride)
				}
				n, _, err := tx.WriteMsgUDP(data, segmentControl(unix.UDP_SEGMENT, 2, stride), rx.LocalAddr().(*net.UDPAddr))
				if err != nil || n != len(data) {
					t.Fatal(n, err)
				}
			}
			expect := func(count int) {
				t.Helper()
				c.packet.readMu.Lock()
				n, err := r.deliverReady(t.Context(), c.packet, rx, out[:], sizes[:], sink, desktopKernelReadWidth)
				c.packet.readMu.Unlock()
				if err != nil || n != count {
					t.Fatalf("ready QUIC groups: got %d datagrams, want %d, err %v", n, count, err)
				}
				for i := range n {
					if receiver != nil {
						sizes[i], err = receiver.Read(out[i])
						if err != nil {
							t.Fatal(err)
						}
					}
					length := stride
					if i%8 == 7 {
						length -= 37
					}
					if sizes[i] != length || !bytes.Equal(out[i][:length], bytes.Repeat([]byte{byte(i + 1)}, length)) {
						t.Fatalf("datagram %d changed", i)
					}
				}
			}
			send(1)
			expect(8)
			send(1)
			send(9)
			expect(16)
		})
	}
}

// A short datagram terminates its segment, not the entire native write.
// Exercise the real Linux segmentation and verify every wire boundary.
func TestFixedReadyMixedSegments(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			open := func() *net.UDPConn {
				u, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(addr)})
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { u.Close() })
				if e = u.SetDeadline(time.Now().Add(3 * time.Second)); e != nil {
					t.Fatal(e)
				}
				return u
			}
			tx, rx := open(), open()
			src, dst := tx.LocalAddr().(*net.UDPAddr).AddrPort(), rx.LocalAddr().(*net.UDPAddr).AddrPort()
			raw, err := tx.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			c := fixedBurstSocket(t.Context(), new(fixedBurstAuthority), tx, src, dst)
			defer c.packet.socket.cancel()
			c.packet.room = &desktopSendRoom{available: func() int { return 24 }}
			c.packet.room.segment.Store(true)
			// A short final segment can occur at a record boundary anywhere in
			// a tunnel read. Every frame retains its existing transport prefix.
			input := make([][]byte, 24)
			for i := range input {
				n := 1408
				if i == 10 || i == 21 {
					n = 192
				}
				input[i] = bytes.Repeat([]byte{byte(i + 1)}, n+16)
			}
			calls := 0
			err = c.packet.sendPhysical(t.Context(), raw, dst, input, 16, func(fd uintptr, v []desktopFixedMessage) (int, syscall.Errno) {
				calls++
				return desktopSendMMsg(fd, v)
			})
			if err != nil {
				t.Fatal(err)
			}
			var read [1500]byte
			for i, frame := range input {
				n, sender, e := rx.ReadFromUDPAddrPort(read[:])
				if e != nil || sender != src || !bytes.Equal(read[:n], frame[16:]) {
					t.Fatalf("bad frame %d: %d %v", i, n, e)
				}
			}
			if calls != 1 {
				t.Fatalf("ready mixed vector split across %d submissions", calls)
			}
		})
	}
}

func TestFixedMixedSegmentSuffix(t *testing.T) {
	for _, tc := range []string{"partial", "unsupported", "revoke", "control-capacity", "scalar-prefix"} {
		t.Run(tc, func(t *testing.T) {
			peer := netip.MustParseAddrPort("192.0.2.44:12000")
			p, raw := physicalGSOTestSocket(t, peer, DesktopLinuxSocketOptions{NativePacketTunnel: true})
			p.room.available = func() int { return 24 }
			input := make([][]byte, 24)
			for i := range input {
				n := 1408
				if i%8 == 7 || tc == "control-capacity" && i%2 == 1 || tc == "scalar-prefix" && i == 0 {
					n = 128
				}
				input[i] = bytes.Repeat([]byte{byte(i + 1)}, n)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			accepted, calls := 0, 0
			err := p.sendPhysical(ctx, raw, peer, input, 0, func(_ uintptr, v []desktopFixedMessage) (int, syscall.Errno) {
				calls++
				if len(v) > 8 || len(v) == 0 || calls > 5 {
					t.Fatal("unbounded message vector", len(v), calls)
				}
				if calls == 1 && tc != "control-capacity" && len(v) < 3 {
					t.Fatalf("mixed submission missing suffix: %d", len(v))
				}
				if calls == 2 && tc == "unsupported" {
					return -1, unix.EINVAL
				}
				if calls == 1 && tc != "control-capacity" {
					v = v[:1]
				}
				for i := range v {
					h := v[i].header
					if tc == "unsupported" && calls > 2 && (h.Iovlen != 1 || h.Control != nil) {
						t.Fatal("GSO fallback not applied")
					}
					for _, b := range unsafe.Slice(h.Iov, h.Iovlen) {
						if accepted >= len(input) || b.Base != &input[accepted][0] || b.Len != uint64(len(input[accepted])) {
							t.Fatal("replayed or reordered", accepted)
						}
						v[i].size += uint32(b.Len)
						accepted++
					}
				}
				if tc == "revoke" {
					cancel()
				}
				return len(v), 0
			})
			if tc == "revoke" {
				if !errors.Is(err, net.ErrClosed) || calls != 1 || accepted != 8 {
					t.Fatal(err, calls, accepted)
				}
			} else if err != nil || accepted != len(input) {
				t.Fatal(err, calls, accepted)
			}
		})
	}
}
