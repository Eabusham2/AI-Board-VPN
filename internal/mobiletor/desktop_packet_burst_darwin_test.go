//go:build darwin && !ios

package mobiletor

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the actual connector crossing many 16-bit sequence values.
// Work in bounded bursts to keep test load below the socket grant.
func TestDarwinCompleteBoundedBursts(t *testing.T) {
	for _, connected := range []bool{true, false} {
		bind := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
		peer, err := net.ListenUDP("udp4", bind)
		if err != nil {
			t.Fatal(err)
		}
		remote := peer.LocalAddr().(*net.UDPAddr)
		var receiver *net.UDPConn
		if connected {
			receiver, err = net.DialUDP("udp4", bind, remote)
		} else {
			receiver, err = net.ListenUDP("udp4", bind)
		}
		if err != nil {
			t.Fatal(err)
		}
		raw, err := receiver.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		DarwinDatagramHeadroom(raw)
		target := receiver.LocalAddr().(*net.UDPAddr)
		src := netip.AddrPortFrom(remote.AddrPort().Addr().Unmap(), remote.AddrPort().Port())
		var live atomic.Bool
		live.Store(true)
		reader := DarwinDatagramDrain(context.Background(), receiver, src, live.Load)
		c := DarwinQUICReader(receiver, reader, live.Load)
		if err := c.SetDeadline(time.Now().Add(35 * time.Second)); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, 1500)
		got := make([]byte, 65535)
		const size = 32
		const groups = 3072
		for group := 0; group < groups; group++ {
			for index := 0; index < size; index++ {
				seq := group*size + index
				length := 17 + (seq*73)%1448
				binary.LittleEndian.PutUint32(packet, uint32(seq))
				packet[length-1] = byte(seq)
				if n, err := peer.WriteToUDP(packet[:length], target); n != length || err != nil {
					t.Fatal(seq, "send", n, err)
				}
			}
			for index := 0; index < size; index++ {
				seq := group*size + index
				length := 17 + (seq*73)%1448
				n, e := c.Read(got)
				if e != nil || n != length || binary.LittleEndian.Uint32(got) != uint32(seq) || got[n-1] != byte(seq) {
					t.Fatalf("record %d of %d, connected %v: got %d want %d, err %v", seq, size*groups, connected, n, length, e)
				}
			}
		}
		if !bytes.Equal(packet[:4], got[:4]) {
			t.Fatal("incorrect final packet")
		}
		live.Store(false)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		peer.Close()
		t.Log("Exact protected sequence", connected, groups*size)
	}
}
