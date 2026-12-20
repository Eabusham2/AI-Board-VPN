//go:build linux

package mobiletor

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Signal when the caller has reached control admission, with the policy
// mutex held by the test. No timing assumption is needed to cancel a renewal.
type linuxGrantGate struct {
	context.Context
	reached chan struct{}
}

func (c linuxGrantGate) Err() error {
	err := c.Context.Err()
	select {
	case c.reached <- struct{}{}:
	default:
	}
	return err
}

func linuxGrantExample(proto string) (*DesktopLinuxSocketPolicy, DesktopSocketGrant) {
	g := DesktopSocketGrant{Sequence: 8, Network: proto, SocketID: "example-socket", Local: netip.MustParseAddrPort("192.0.2.40:33121"), Remote: netip.MustParseAddrPort("192.0.2.41:43221")}
	p := &DesktopLinuxSocketPolicy{sequence: 28}
	p.current.Store(true)
	p.observed.Store(time.Now().UnixMilli())
	p.options.PrivateDestinations = []DesktopLinuxSocketDestination{{Network: g.Network, Address: g.Remote}}
	return p, g
}
func linuxGrantFinish(t *testing.T, g DesktopSocketGrant, r DesktopSocketReceipt, err error, submitted bool) {
	t.Helper()
	before := g
	before.Sequence--
	peer := &desktopSocketPeer{applying: true, valid: true, request: g, receipt: DesktopSocketReceipt{Grant: before}}
	s := &desktopSocket{broker: &DesktopSocketBroker{}, closing: true}
	if err == nil || s.finishApply(t.Context(), peer, before, g, r, err) == nil || peer.valid || peer.applying {
		t.Fatal("a rejected renewal must remain unavailable")
	}
	want := before
	if submitted {
		want = g
	}
	if peer.request != want {
		t.Fatalf("wrong sequence retained for revoke, got %d want %d", peer.request.Sequence, want.Sequence)
	}
}

func TestLinuxGrantCancellationAtAdmission(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		t.Run(proto, func(t *testing.T) {
			p, g := linuxGrantExample(proto)
			p.mu.Lock()
			ctx, cancel := context.WithCancel(t.Context())
			gate := linuxGrantGate{Context: ctx, reached: make(chan struct{}, 1)}
			result := make(chan error, 1)
			// Directly exercise the common admission used for TCP and SOCKS UDP.
			go func() {
				_, _, err := p.call(gate, desktopLinuxRequest{Operation: "grant", Grant: g, Capture: g.Capture}, nil, true)
				result <- err
			}()
			<-gate.reached
			cancel()
			p.mu.Unlock()
			e := <-result
			if !errors.Is(e, net.ErrClosed) || p.sequence != 28 || p.socketActivity {
				t.Fatal("unexpected submission during cancellation", e)
			}
			linuxGrantFinish(t, g, DesktopSocketReceipt{}, e, false)
		})
	}
}
func TestLinuxGrantEarlyRejection(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		p, g := linuxGrantExample(proto)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		r, e := desktopSocketGrantControlled(ctx, p, g)
		if !errors.Is(e, net.ErrClosed) {
			t.Fatal(e)
		}
		linuxGrantFinish(t, g, r, e, false)
		p.current.Store(false)
		r, e = p.Grant(t.Context(), g)
		linuxGrantFinish(t, g, r, e, false)
		g.Sequence = 1
		r, e = p.Grant(nil, g)
		linuxGrantFinish(t, g, r, e, false)
	}
	p, g := linuxGrantExample("udp")
	socks := &desktopLinuxSOCKSRelayPolicy{owner: p, association: desktopLinuxSOCKSAssociation{Remote: g.Remote, Binding: g.Binding, SocketID: g.SocketID}}
	p.closing.Store(true)
	r, err := socks.Grant(t.Context(), g)
	linuxGrantFinish(t, g, r, err, false)
}
func linuxGrantPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	f, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	open := func(fd int) *net.UnixConn {
		file := os.NewFile(uintptr(fd), "test-control")
		c, e := net.FileConn(file)
		file.Close()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c.(*net.UnixConn)
	}
	return open(f[0]), open(f[1])
}
func TestLinuxGrantControlDeadline(t *testing.T) {
	p, g := linuxGrantExample("tcp")
	p.channel, _ = linuxGrantPair(t)
	_ = p.channel.Close()
	r, err := p.Grant(t.Context(), g)
	if p.sequence != 28 {
		t.Fatal("unsent deadline failure consumed a guardian sequence")
	}
	linuxGrantFinish(t, g, r, err, false)
}

func TestLinuxGrantDeliveryUnknown(t *testing.T) {
	p, g := linuxGrantExample("tcp")
	var remote *net.UnixConn
	p.channel, remote = linuxGrantPair(t)
	p.command = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	r, err := p.Grant(ctx, g)
	// The guardian received a request but never replied. Revocation may
	// only reference the attempted sequence. Never infer the old identity.
	if p.sequence != 29 || p.current.Load() || !p.socketActivity || err == nil {
		t.Fatal("unknown control outcome is not fail-closed")
	}
	if e := remote.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if n, e := remote.Read(make([]byte, 32768)); n == 0 || e != nil {
		t.Fatal("no control request", n, e)
	}
	// An empty receipt does not turn a lost response into a cancelled grant.
	linuxGrantFinish(t, g, r, err, true)
}
func TestLinuxGrantRollbackBinding(t *testing.T) {
	_, g := linuxGrantExample("tcp")
	other := g
	other.Sequence++
	linuxGrantFinish(t, g, DesktopSocketReceipt{}, desktopSocketUnsubmittedGrant(other, net.ErrClosed), true)
	linuxGrantFinish(t, g, DesktopSocketReceipt{Grant: g}, desktopSocketUnsubmittedGrant(g, net.ErrClosed), true)
}
