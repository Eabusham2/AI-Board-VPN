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

	"golang.org/x/sys/unix"
)

type linuxStopProbe struct {
	*DesktopLinuxSocketPolicy
	peer             *net.TCPConn
	file             *os.File
	expected         DesktopSocketGrant
	notices, revokes int
	reset            bool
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
	if errors.Is(e, syscall.ECONNRESET) && n == 0 {
		p.reset = true
		// A disconnected descriptor can still report the old address.
		// Check real port exclusion while the permission remains installed.
		network := "tcp4"
		if g.Local.Addr().Is6() {
			network = "tcp6"
		}
		duplicate, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(g.Local))
		if duplicate != nil {
			duplicate.Close()
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			p.failure = errors.New("early TCP port release")
		}
	} else if e == io.EOF && n == 0 {
		p.notices++
	} else if !errors.Is(e, os.ErrDeadlineExceeded) || n != 0 {
		p.failure = errors.New("unexpected peer payload or socket error during retirement")
	}
	return nil
}
func TestLinuxFinishOrder(t *testing.T) {
	for _, family := range []string{"tcp4", "tcp6"} {
		for _, scenario := range []string{"connected", "peer-writing", "late ack", "drained late ack", "stream stopped", "stream complete", "stream EOF", "stream expired", "cancelled bulk", "drained bulk", "wrong socket", "small reply", "expired bulk", "writing", "off", "non-node", "expired", "mismatch", "owner changed", "address changed", "other interface", "external", "unknown grant"} {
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
				streaming := scenario == "late ack" || scenario == "drained late ack" || scenario == "stream stopped" || scenario == "stream complete" || scenario == "stream EOF" || scenario == "stream expired"
				bulk := streaming || scenario == "cancelled bulk" || scenario == "drained bulk" || scenario == "small reply" || scenario == "wrong socket" || scenario == "expired bulk" || scenario == "writing" || scenario == "off" || scenario == "non-node"
				var keeper *desktopSocketKeeper
				d := net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) error {
					var x error
					e := c.Control(func(fd uintptr) {
						x = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, "lo")
					})
					if err := errors.Join(e, x); err != nil || !bulk {
						return err
					}
					// Like the protected client, bind explicitly before the permit.
					ip := netip.MustParseAddr("127.0.0.1")
					if family == "tcp6" {
						ip = netip.IPv6Loopback()
					}
					for range 8 {
						port := desktopLinuxAvailablePort("32768 60999", "1024", "")
						if port == 0 {
							return errors.New("no port")
						}
						var err error
						keeper, _, err = desktopSocketBindTCPPort(c, ip, port)
						if !errors.Is(err, syscall.EADDRINUSE) {
							return err
						}
					}
					return syscall.EADDRINUSE
				}}
				stream, e := d.DialContext(t.Context(), family, listener.Addr().String())
				if e != nil {
					t.Fatal(e)
				}
				defer stream.Close()
				if keeper != nil {
					defer keeper.Close()
				}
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
				if bulk && scenario != "non-node" {
					owner.nft = &desktopLinuxNFT{TableName: desktopLinuxNodeTable(owner.capture)}
				}
				owner.observed.Store(time.Now().UnixMilli())
				owner.current.Store(true)
				owner.options.PrivateDestinations = []DesktopLinuxSocketDestination{{Network: "tcp", Address: remote}}
				binding := DesktopSocketBinding{Owner: owner.owner, InterfaceName: "lo", InterfaceIndex: 1, LocalAddress: local.Addr()}
				g := DesktopSocketGrant{Capture: owner.capture, Binding: binding, SocketID: "fixture-tcp", Network: "tcp", Local: local, Remote: remote, Sequence: 5}
				r := &linuxStopProbe{DesktopLinuxSocketPolicy: owner, peer: other.(*net.TCPConn), file: file}
				b := &DesktopSocketBroker{ctx: ctx, capture: owner.capture, policy: r, owner: owner.owner, current: func() bool { return true }}
				c := &desktopImportedTCP{TCPConn: tcp, remote: remote}
				q := &desktopSocketPeer{}
				s := &desktopSocket{keeper: keeper, ctx: ctx, cancel: cancel, broker: b, conn: c, network: "tcp", id: g.SocketID, binding: binding, remote: remote, local: local, sourceFile: file,
					operation: make(chan struct{}), done: make(chan struct{}), peers: map[netip.AddrPort]*desktopSocketPeer{remote: q}}
				b.sockets = map[*desktopSocket]struct{}{s: {}}
				now := time.Now()
				q.valid = true
				want := 0
				switch scenario {
				case "cancelled bulk", "drained bulk", "small reply", "wrong socket", "expired bulk", "writing", "off", "non-node":
					body := make([]byte, 64<<10)
					if scenario == "small reply" {
						body = body[:32]
					}
					if n, err := other.Write(body); err != nil || n != len(body) {
						t.Fatal("queued response", n, err)
					}
					if scenario == "drained bulk" {
						if _, err := io.ReadFull(tcp, body); err != nil {
							t.Fatal(err)
						}
					} else {
						// Wait for actual queued data rather than a scheduling delay.
						until := time.Now().Add(time.Second)
						for {
							var queued int
							if e = raw.Control(func(h uintptr) { queued, _ = unix.IoctlGetInt(int(h), unix.TIOCINQ) }); e != nil {
								t.Fatal(e)
							}
							if queued >= len(body) {
								break
							}
							if time.Now().After(until) {
								t.Fatal("missing test response")
							}
							time.Sleep(time.Millisecond)
						}
					}
					if scenario != "cancelled bulk" {
						want = 1
					}
					switch scenario {
					case "writing":
						// Fill a local direction with a bounded write. A real unacknowledged
						// upload and an unread reply must not be discarded together.
						if e := other.(*net.TCPConn).SetReadBuffer(4096); e != nil {
							t.Fatal(e)
						}
						if e := tcp.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); e != nil {
							t.Fatal(e)
						}
						if _, e := tcp.Write(make([]byte, 4<<20)); e != nil && !errors.Is(e, os.ErrDeadlineExceeded) {
							t.Fatal(e)
						}
						var pending int
						var ended bool
						if e = raw.Control(func(h uintptr) {
							pending, _ = unix.IoctlGetInt(int(h), unix.TIOCOUTQ)
							ended = desktopEndUnreadTCP(int(h), keeper, local)
						}); e != nil || pending <= 0 || ended {
							t.Fatal("pending write changed", pending, ended, e)
						}
						return
					case "wrong socket":
						otherFile, e := os.Open(os.DevNull)
						if e != nil {
							t.Fatal(e)
						}
						s.keeper = &desktopSocketKeeper{file: otherFile, fixedTCP: local}
					case "expired bulk":
						now = now.Add(-time.Minute)
						want = 0
					case "off":
						owner.options.HostProtectionOff = true
						want = 0
					}
				case "stream stopped", "stream complete", "stream EOF", "stream expired", "late ack", "drained late ack":
					// The reader may have consumed every full burst when the user
					// cancels. There may be only a final short segment in flight.
					if e := other.SetWriteDeadline(time.Now().Add(time.Second)); e != nil {
						t.Fatal(e)
					}
					if e := tcp.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
						t.Fatal(e)
					}
					chunk := make([]byte, 32<<10)
					for range 40 {
						if _, err := other.Write(chunk); err != nil {
							t.Fatal(err)
						}
						if _, err := io.ReadFull(tcp, chunk); err != nil {
							t.Fatal(err)
						}
					}
					switch scenario {
					case "late ack", "drained late ack":
						// The peer can defer the ACK for a short final request. Make it
						// independent of the arrival of additional response data.
						if scenario == "late ack" {
							if _, err := other.Write(chunk[:1100]); err != nil {
								t.Fatal(err)
							}
						} else {
							want = 1
						}
						peerFD, err := other.(*net.TCPConn).SyscallConn()
						if err != nil {
							t.Fatal(err)
						}
						var setErr error
						if err := peerFD.Control(func(fd uintptr) { setErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, 0) }); err != nil || setErr != nil {
							t.Fatal(err, setErr)
						}
						if _, err := tcp.Write(chunk[:25]); err != nil {
							t.Fatal(err)
						}
						if _, err := io.ReadFull(other, chunk[:25]); err != nil {
							t.Fatal(err)
						}
					case "stream EOF":
						if err := other.(*net.TCPConn).CloseWrite(); err != nil {
							t.Fatal(err)
						}
						if n, e := tcp.Read(chunk); n != 0 || e != io.EOF {
							t.Fatal(n, e)
						}
						want = 1
					case "stream complete":
						want = 1
					default:
						if _, err := other.Write(chunk[:1000]); err != nil {
							t.Fatal(err)
						}
						if scenario == "stream expired" {
							now = now.Add(-time.Minute)
						}
					}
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
				if r.reset != (scenario == "cancelled bulk" || scenario == "stream stopped" || scenario == "late ack") {
					t.Fatalf("unexpected termination for %s: reset=%t", scenario, r.reset)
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

func TestTCPPortChoice(t *testing.T) {
	for _, item := range []struct {
		bounds, min, reserved string
		usable                bool
	}{
		{"32768 60999\n", "1024\n", "\n", true},
		{"32768 60999", "1024", "49000-50000", false},
		{"34567 35000", "0", "", false},
		{"45000 40000", "0", "", false},
		{"22 65535", "0", "", false},
		{"32768 65536", "0", "", false},
		{"32768 65535", "45000", "", false},
		{"invalid", "0", "", false},
		{"32768 65535", "invalid", "", false},
	} {
		port := desktopLinuxAvailablePort(item.bounds, item.min, item.reserved)
		if item.usable {
			if port < 32768 || port > 60999 {
				t.Fatal("outside local allocation range", port)
			}
		} else if port != 0 {
			t.Fatal("an uncertain range must use the kernel allocator")
		}
	}
}

func TestLinuxBurstBeforeFinalWriteACK(t *testing.T) {
	const now int64 = 10000
	ack := DesktopSocketReceipt{ObservedAt: now, ExpiresAt: now + 7000}
	flight := unix.TCPInfo{State: desktopTCPEstablished, Bytes_received: 2 << 20, Unacked: 1, Rtt: 1800}
	if got := desktopBurstWait(&flight, &ack, now); got != 4 {
		t.Fatalf("last ACK cannot arrive in time: %d", got)
	}
	// Readiness may be checked even with one segment in flight. Final
	// shutdown must still preserve outstanding writes (TestLinuxFinishOrder).
	for _, edit := range []func(*unix.TCPInfo){
		func(i *unix.TCPInfo) { i.State = 8 },
		func(i *unix.TCPInfo) { i.Unacked = 2 },
		func(i *unix.TCPInfo) { i.Notsent_bytes = 1 },
		func(i *unix.TCPInfo) { i.Bytes_received = 512 },
		func(i *unix.TCPInfo) { i.Last_data_recv = 101 },
	} {
		info := flight
		edit(&info)
		if desktopBurstWait(&info, &ack, now) != 0 {
			t.Fatal("ineligible stream extended")
		}
	}
	flight.Rtt = ^uint32(0)
	if got := desktopBurstWait(&flight, &ack, now); got != 10 {
		t.Fatal(got)
	}
	ack.ExpiresAt = now + 11
	if desktopBurstWait(&flight, &ack, now) != 0 || desktopBurstWait(&flight, &ack, now-1) != 0 {
		t.Fatal("unverified wait")
	}
}
