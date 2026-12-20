//go:build linux && !android

package main

import (
	"bytes"
	"io"
	"net"
	"router-vpn/internal/directaes"
	"testing"
	"testing/synctest"
	"time"
)

func TestTunnelReadyWindow(t *testing.T) {
	for _, fail := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var got, want [][]byte
			var counts []int
			interrupted := 0
			busy := make(chan struct{})
			release := make(chan struct{})
			w := startReplyWindow(func(p [][]byte) error {
				if len(counts) == 0 {
					close(busy)
					<-release
				}
				counts = append(counts, len(p))
				for _, f := range p {
					got = append(got, bytes.Clone(f))
				}
				if fail && len(counts) == 2 {
					return io.ErrShortWrite
				}
				return nil
			}, func() { interrupted++ }, true)
			put := func(n int) {
				p := bytes.Repeat([]byte{byte(len(want) + 1)}, n)
				want = append(want, bytes.Clone(p))
				if e := w.enqueue([][]byte{p}); e != nil {
					t.Fatal(e)
				}
				clear(p)
			}
			put(1)
			<-busy
			for i := 0; i < directaes.MaxReadyReplies+5; i++ {
				put(1280 + i%2)
			}
			// Force a borrowed large packet behind a partial copied block.
			loan := bytes.Repeat([]byte{0xf3}, directaes.MaxDatagram)
			want = append(want, bytes.Clone(loan))
			done := make(chan error, 1)
			go func() { done <- w.enqueue([][]byte{loan}) }()
			synctest.Wait()
			close(release)
			e := <-done
			if (e != nil) != fail {
				t.Fatal(e)
			}
			e = w.finish()
			if (e == io.ErrShortWrite) != fail || (interrupted != 0) != fail {
				t.Fatal("error", e, interrupted)
			}
			if len(w.free) != replyBlockCount || len(w.ready) != 0 || w.failed != nil {
				t.Fatal("not fully retired")
			}
			if len(counts) < 2 || counts[0] != 1 || counts[1] != directaes.MaxReadyReplies {
				t.Fatalf("not joined %v", counts)
			}
			if fail {
				want = want[:directaes.MaxReadyReplies+1]
			} else if len(counts) != 4 || counts[2] != 5 || counts[3] != 1 {
				t.Fatal("loan", counts)
			}
			if len(want) != len(got) {
				t.Fatal("wrong count", len(got), len(want))
			}
			for i, p := range want {
				if !bytes.Equal(p, got[i]) {
					t.Fatal("overwrite", i)
				}
			}
			for len(w.free) > 0 {
				b := <-w.free
				if b.n != 0 || b.borrowed {
					t.Fatal("loan retained")
				}
				for i, v := range b.view {
					if v != nil || b.payload[i] != [replyWidth]byte{} {
						t.Fatal("unwiped retained buffer")
					}
				}
			}
		})
	}
}

func TestPairedRelaySource(t *testing.T) {
	up, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	if err = up.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		wg     bool
		source string
	}{{false, "127.0.0.1"}, {true, "127.0.0.2"}} {
		target := up.LocalAddr().String()
		c, e := dialPacketService(target, tc.wg)
		if e != nil {
			t.Fatal(e)
		}
		if c.RemoteAddr().String() != target {
			t.Fatal("destination changed")
		}
		if _, e = c.Write([]byte{23}); e != nil {
			t.Fatal(e)
		}
		var scratch [2]byte
		n, from, e := up.ReadFromUDP(scratch[:])
		if e != nil || n != 1 || scratch[0] != 23 || from.IP.String() != tc.source {
			t.Fatal(n, from, e)
		}
		if _, e = up.WriteToUDP([]byte{31}, from); e != nil {
			t.Fatal(e)
		}
		if err = c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, e = c.Read(scratch[:]); e != nil || n != 1 || scratch[0] != 31 {
			t.Fatal(n, e)
		}
		c.Close()
	}
}

func TestDirectWireGuardPort(t *testing.T) {
	for _, service := range []struct {
		server   directServer
		expected [5]bool
	}{
		{directServer{}, [5]bool{}},
		{directServer{burstPorts: [4]uint16{38501, 38502, 38503, 38504}}, [5]bool{true, true}},
	} {
		if service.server.directWireGuardPort(0) {
			t.Fatal("empty service")
		}
		for i, ok := range service.expected {
			if service.server.directWireGuardPort(uint16(38501+i)) != ok {
				t.Fatal("wrong service", i)
			}
		}
	}
}
