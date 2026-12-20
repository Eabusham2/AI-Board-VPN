//go:build darwin && !ios

package mobiletor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDarwinFixedDatagrams(t *testing.T) {
	for _, connected := range []bool{false, true} {
		bind := "broker"
		if connected {
			bind = "connected"
		}
		t.Run(bind, func(t *testing.T) {
			address := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
			listen := func() *net.UDPConn {
				c, err := net.ListenUDP("udp4", address)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			sender := listen()
			peer := sender.LocalAddr().(*net.UDPAddr)
			source := netip.AddrPortFrom(peer.AddrPort().Addr().Unmap(), peer.AddrPort().Port())
			var receiver *net.UDPConn
			if connected {
				var err error
				receiver, err = net.DialUDP("udp4", address, peer)
				if err != nil {
					t.Fatal(err)
				}
				defer receiver.Close()
			} else {
				receiver = listen()
			}
			send := func(from *net.UDPConn, b []byte) {
				t.Helper()
				n, err := from.WriteToUDP(b, receiver.LocalAddr().(*net.UDPAddr))
				if n != len(b) || err != nil {
					t.Fatal("UDP loopback send", n, err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var live atomic.Bool
			current := func() bool { return live.Load() }
			if DarwinDatagramDrain(ctx, receiver, source, current) != nil {
				t.Fatal("retired owner admitted")
			}
			live.Store(true)
			drain := DarwinDatagramDrain(ctx, receiver, source, current)
			if drain == nil {
				t.Fatal("fixed peer unavailable")
			}
			packets := [][]byte{make([]byte, 5), make([]byte, 5), make([]byte, 5), make([]byte, 5)}
			sizes := make([]int, 4)
			if n, err := drain(packets, sizes[:3]); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
				t.Fatal("malformed batch admitted")
			}
			if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if !connected {
				send(listen(), []byte{9, 9, 9, 9, 9})
			}
			send(sender, []byte{1})
			if n, err := drain(packets, sizes); n != 1 || err != nil || sizes[0] != 1 || packets[0][0] != 1 || packets[0][1] != 0 {
				t.Fatal("single packet delayed or wrong peer", n, err)
			}
			// A successful send does not guarantee the datagram has reached
			// the receive queue. Test the prefix and the tail across however
			// many immediate reads Darwin makes available, including a single.
			const burst = 37
			for i := 0; i < burst; i++ {
				send(sender, []byte{byte(i + 2)})
			}
			maxBatch := 0
			for consumed := 0; consumed < burst; {
				n, err := drain(packets, sizes)
				if err != nil || n < 1 || n > len(packets) || consumed+n > burst {
					t.Fatal("invalid burst", consumed, n, err)
				}
				for i := 0; i < n; i++ {
					if sizes[i] != 1 || packets[i][0] != byte(consumed+i+2) {
						t.Fatal("out of order", consumed, sizes, packets)
					}
				}
				maxBatch = max(maxBatch, n)
				consumed += n
			}
			t.Logf("largest immediate burst %d", maxBatch)
			send(sender, []byte{7})
			send(sender, []byte("oversized"))
			if n, err := drain(packets, sizes); n != 1 || err != nil || packets[0][0] != 7 {
				t.Fatal("valid prefix lost", n, err)
			}
			if n, err := drain(packets, sizes); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
				t.Fatal("oversized record was truncated", n, err)
			}
			var calls atomic.Int32
			revoked := DarwinDatagramDrain(ctx, receiver, source, func() bool { return calls.Add(1) < 3 })
			send(sender, []byte{8})
			if n, err := revoked(packets, sizes); n != 0 || !errors.Is(err, net.ErrClosed) || packets[0][0] != 7 {
				t.Fatal("revoked grant returned data", n, err)
			}
			if err := receiver.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if n, err := drain(packets, sizes); n != 0 || err == nil {
				t.Fatal("read deadline not enforced", n)
			}
			cancel()
			if n, err := drain(packets, sizes); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatal("late receive", n, err)
			}
		})
	}
}

// Exercise the actual Darwin message vector, including the unconnected
// descriptor used by the desktop broker. No address is inferred from order.
func TestDarwinProtectedVector(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		for _, connected := range []bool{false, true} {
			t.Run(network+map[bool]string{false: "broker", true: "connected"}[connected], func(t *testing.T) {
				addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
				if network == "udp6" {
					addr.IP = net.IPv6loopback
				}
				peer, err := net.ListenUDP(network, addr)
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				dst := peer.LocalAddr().(*net.UDPAddr)
				var receiver *net.UDPConn
				if connected {
					receiver, err = net.DialUDP(network, addr, dst)
				} else {
					receiver, err = net.ListenUDP(network, addr)
				}
				if err != nil {
					t.Fatal(err)
				}
				defer receiver.Close()
				remote := receiver.LocalAddr().(*net.UDPAddr)
				write := func(c *net.UDPConn, b []byte) {
					n, e := c.WriteToUDP(b, remote)
					if e != nil || n != len(b) {
						t.Fatal("send", n, e)
					}
				}
				unrelated, err := net.ListenUDP(network, addr)
				if err != nil {
					t.Fatal(err)
				}
				defer unrelated.Close()
				target := netip.AddrPortFrom(dst.AddrPort().Addr().Unmap(), dst.AddrPort().Port())
				if err = receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				raw, err := receiver.SyscallConn()
				if err != nil {
					t.Fatal(err)
				}
				var chunks [4][]byte
				var lengths [4]int
				var v darwinMessageVector
				write(peer, []byte{3, 4})
				if !connected {
					write(unrelated, []byte{1, 1})
				}
				write(peer, []byte{5, 6})
				write(peer, []byte{7, 8})
				var bad, seen, largest int
				for seen < 3 {
					var got, rejected int
					var e error
					err = raw.Read(func(fd uintptr) bool {
						got, rejected, e = v.receive(fd, 4, target, &chunks, &lengths)
						return e != syscall.EAGAIN
					})
					if err != nil || e != nil || v.disabled {
						t.Fatal("system vector", got, rejected, e, err)
					}
					largest = max(largest, got)
					bad += rejected
					for i := 0; i < got; i++ {
						if lengths[i] != 2 || chunks[i][0] != byte(3+2*seen) || chunks[i][1] != byte(4+2*seen) {
							t.Fatal("unexpected data or order", seen)
						}
						seen++
					}
				}
				t.Log("largest burst", largest)
				if !connected && bad != 1 || connected && bad != 0 {
					t.Fatal("unexpected source count", bad)
				}
				live := true
				drain := DarwinDatagramDrain(context.Background(), receiver, target, func() bool { return live })
				bufs := [][]byte{make([]byte, 65535), make([]byte, 65535), make([]byte, 65535), make([]byte, 65535)}
				sizes := make([]int, len(bufs))
				for i := 0; i < 32; i++ {
					if !connected && i%6 == 0 {
						write(unrelated, []byte{255})
					}
					write(peer, []byte{byte(i)})
				}
				drainLargest := 0
				for consumed := 0; consumed < 32; {
					n, e := drain(bufs, sizes)
					if e != nil || n < 1 || n > 4 || n+consumed > 32 {
						t.Fatal("vector drain", consumed, n, e)
					}
					for i := 0; i < n; i++ {
						if sizes[i] != 1 || bufs[i][0] != byte(consumed+i) {
							t.Fatal("packet lost or reordered", consumed, i)
						}
					}
					drainLargest = max(drainLargest, n)
					consumed += n
				}
				t.Log("largest protected read", drainLargest)
				write(peer, nil)
				if n, e := drain(bufs, sizes); n != 1 || e != nil || sizes[0] != 0 {
					t.Fatal("empty datagram", n, e, sizes[0])
				}
				if err = receiver.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				if n, e := drain(bufs, sizes); n > 0 || e == nil {
					t.Fatal("timeout not honored", n, e)
				}
				live = false
				if n, e := drain(bufs, sizes); n > 0 || !errors.Is(e, net.ErrClosed) {
					t.Fatal("revoked", n, e)
				}
			})
		}
	}
}

func TestDarwinRevocationOwnsReadResult(t *testing.T) {
	for _, length := range []int{128, 65535} {
		receiver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		var allowed atomic.Bool
		allowed.Store(true)
		var calls atomic.Int32
		checked := make(chan struct{})
		grant := func() bool {
			v := allowed.Load()
			if calls.Add(1) == 2 {
				close(checked)
			}
			return v
		}
		peer := netip.MustParseAddrPort("127.0.0.1:11231")
		read := DarwinDatagramDrain(context.Background(), receiver, peer, grant)
		errc := make(chan error, 1)
		go func() { _, e := read([][]byte{make([]byte, length), make([]byte, length)}, make([]int, 2)); errc <- e }()
		select {
		case <-checked:
		case <-time.After(time.Second):
			t.Fatal("waiting for receive")
		}
		allowed.Store(false)
		if e := receiver.SetReadDeadline(time.Now().Add(-time.Second)); e != nil {
			t.Fatal(e)
		}
		select {
		case e := <-errc:
			if !errors.Is(e, net.ErrClosed) {
				t.Fatalf("socket retired, read returned %v", e)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("reader remained blocked")
		}
		if e := receiver.Close(); e != nil {
			t.Fatal(e)
		}
	}
}

func TestDarwinQUICBufferedDeadlineAndRevocation(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	live := true
	var calls int
	fill := func(frames [][]byte, sizes []int) (int, error) {
		calls++
		for i := range frames {
			sizes[i] = copy(frames[i], []byte{byte(4*(calls-1) + i), 4, 5})
		}
		return len(sizes), nil
	}
	read := DarwinQUICReader(left, fill, func() bool { return live })
	defer read.Close()
	if _, ok := read.(syscall.Conn); ok {
		t.Fatal("private descriptor exposed")
	}
	bytes := make([]byte, 2)
	if n, e := read.Read(bytes); n != 2 || e != nil || bytes[0] != 0 {
		t.Fatal(n, e)
	}
	if e := read.SetReadDeadline(time.Now().Add(-time.Second)); e != nil {
		t.Fatal(e)
	}
	if n, e := read.Read(bytes); n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(n, e)
	}
	if e := read.SetDeadline(time.Time{}); e != nil {
		t.Fatal(e)
	}
	for i := 1; i < 5; i++ {
		if n, e := read.Read(bytes); n != 2 || e != nil || bytes[0] != byte(i) || bytes[1] != 4 {
			t.Fatal(n, e, bytes)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	live = false
	if n, e := read.Read(bytes); n != 0 || !errors.Is(e, net.ErrClosed) || calls != 2 {
		t.Fatal("revoked peer", n, e)
	}
	r := read.(*darwinQUICReader)
	if r.index != r.limit {
		t.Fatal("retained after revoke")
	}
}

func TestDarwinQUICReadRetiresOriginalOwner(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	blocked := make(chan struct{})
	read := DarwinQUICReader(left, func(f [][]byte, s []int) (int, error) {
		close(blocked)
		_, err := left.Read(f[0])
		return 0, err
	}, func() bool { return true })
	result := make(chan error, 1)
	go func() { _, e := read.Read(make([]byte, 10)); result <- e }()
	<-blocked
	if e := read.Close(); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-result:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatal("wrong terminal read", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked at close")
	}
}
