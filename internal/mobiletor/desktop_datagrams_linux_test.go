//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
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
		copy(r.wire[i][:], []byte{0xff, byte(i), 0x81})
	}
}
func fixedCheckClean(t *testing.T, r *desktopFixedReader) {
	if r.head != 0 || r.end != 0 {
		t.Fatal("unclaimed")
	}
	for i := range r.wire {
		if r.names[i] != [unix.SizeofSockaddrInet6]byte{} || r.wire[i] != [65535]byte{} {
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
