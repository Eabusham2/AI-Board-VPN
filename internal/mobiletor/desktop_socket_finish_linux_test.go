//go:build linux

package mobiletor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"
)

type linuxStopProbe struct {
	*DesktopLinuxSocketPolicy
	peer             *net.TCPConn
	file             *os.File
	expected         DesktopSocketGrant
	notices, revokes int
	retained         bool
	failure          error
}

func (p *linuxStopProbe) Revoke(ctx context.Context, g DesktopSocketGrant) error {
	p.revokes++
	_, err := p.file.Stat()
	p.retained = err == nil && g == p.expected
	if e := p.peer.SetReadDeadline(time.Now().Add(75 * time.Millisecond)); e != nil {
		p.failure = e
		return nil
	}
	var b [16]byte
	n, e := p.peer.Read(b[:])
	if e == io.EOF && n == 0 {
		p.notices++
	} else if !errors.Is(e, os.ErrDeadlineExceeded) || n != 0 {
		p.failure = errors.New("unexpected peer payload or socket error during retirement")
	}
	return nil
}
func TestLinuxFinishOrder(t *testing.T) {
	for _, family := range []string{"tcp4", "tcp6"} {
		for _, scenario := range []string{"connected", "peer-writing", "expired", "mismatch", "owner changed", "address changed", "other interface", "external", "unknown grant"} {
			t.Run(family+"/"+scenario, func(t *testing.T) {
				// Only the requested loopback addresses are used. No global rules,
				// interface configuration or external permissions are changed.
				addr := "127.0.0.1:0"
				if family == "tcp6" {
					addr = "[::1]:0"
				}
				listener, e := net.Listen(family, addr)
				if e != nil {
					t.Fatal(e)
				}
				defer listener.Close()
				d := net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) error {
					var x error
					e := c.Control(func(fd uintptr) {
						x = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, "lo")
					})
					return errors.Join(e, x)
				}}
				stream, e := d.DialContext(t.Context(), family, listener.Addr().String())
				if e != nil {
					t.Fatal(e)
				}
				defer stream.Close()
				other, e := listener.Accept()
				if e != nil {
					t.Fatal(e)
				}
				defer other.Close()
				local := stream.LocalAddr().(*net.TCPAddr).AddrPort()
				remote := listener.Addr().(*net.TCPAddr).AddrPort()
				tcp := stream.(*net.TCPConn)
				raw, e := tcp.SyscallConn()
				if e != nil {
					t.Fatal(e)
				}
				var file *os.File
				e = raw.Control(func(fd uintptr) {
					copy, err := syscall.Dup(int(fd))
					if err != nil {
						t.Fatal(err)
					}
					syscall.CloseOnExec(copy)
					file = os.NewFile(uintptr(copy), "retained-test-owner")
				})
				if e != nil {
					t.Fatal(e)
				}
				defer file.Close()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				owner := new(DesktopLinuxSocketPolicy)
				owner.observed.Store(time.Now().UnixMilli())
				owner.current.Store(true)
				owner.options.PrivateDestinations = []DesktopLinuxSocketDestination{{Network: "tcp", Address: remote}}
				binding := DesktopSocketBinding{Owner: owner.owner, InterfaceName: "lo", InterfaceIndex: 1, LocalAddress: local.Addr()}
				g := DesktopSocketGrant{Capture: owner.capture, Binding: binding, SocketID: "fixture-tcp", Network: "tcp", Local: local, Remote: remote, Sequence: 5}
				r := &linuxStopProbe{DesktopLinuxSocketPolicy: owner, peer: other.(*net.TCPConn), file: file}
				b := &DesktopSocketBroker{ctx: ctx, capture: owner.capture, policy: r, owner: owner.owner, current: func() bool { return true }}
				c := &desktopImportedTCP{TCPConn: tcp, remote: remote}
				q := &desktopSocketPeer{}
				s := &desktopSocket{ctx: ctx, cancel: cancel, broker: b, conn: c, network: "tcp", id: g.SocketID, binding: binding, remote: remote, local: local, sourceFile: file,
					operation: make(chan struct{}), done: make(chan struct{}), peers: map[netip.AddrPort]*desktopSocketPeer{remote: q}}
				b.sockets = map[*desktopSocket]struct{}{s: {}}
				now := time.Now()
				q.valid = true
				want := 0
				switch scenario {
				case "connected":
					want = 1
				case "peer-writing":
					want = 1
					if _, e = other.Write([]byte("pending response")); e != nil {
						t.Fatal(e)
					}
				case "expired":
					now = now.Add(-time.Minute)
				case "mismatch":
					s.id = "other-current-id"
				case "owner changed":
					owner.current.Store(false)
				case "address changed":
					g.Local = netip.AddrPortFrom(local.Addr(), local.Port()^1)
					s.local = g.Local
				case "other interface":
					g.Binding.InterfaceName = "other"
					s.binding = g.Binding
				case "external":
					s.applicationCurrent = func() bool { return true }
					g.Application = true
				case "unknown grant":
					q.valid = false
				}
				q.request = g
				r.expected = g
				q.receipt = DesktopSocketReceipt{Grant: g, ObservedAt: now.UnixMilli(), ExpiresAt: now.Add(7 * time.Second).UnixMilli()}
				close(s.operation)
				s.io.Add(1)
				s.stop()
				select {
				case <-s.done:
					t.Fatal("released a socket before its read joined")
				default:
				}
				s.io.Done()
				select {
				case <-s.done:
				case <-time.After(2 * time.Second):
					t.Fatal("shutdown did not complete")
				}
				if r.failure != nil || r.revokes != 1 || !r.retained || r.notices != want {
					t.Fatalf("peer completion before revoke got %d want %d, revokes %d, held %t, error %v", r.notices, want, r.revokes, r.retained, r.failure)
				}
				if _, e = file.Stat(); e == nil || len(b.sockets) != 0 {
					t.Fatal("retained after socket retirement")
				}
			})
		}
	}
}
