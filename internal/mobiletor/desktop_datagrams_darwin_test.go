//go:build darwin && !ios

package mobiletor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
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
