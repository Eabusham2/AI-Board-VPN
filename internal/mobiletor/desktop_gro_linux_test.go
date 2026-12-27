//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestDesktopGROAddressLifetime(t *testing.T) {
	c, r, _, _ := fixedTransfer(t)
	defer c.packet.socket.cancel()
	for _, drop := range []bool{false, true} {
		r.limit = 1
		r.group(true)
		r.gro = &desktopUDPGRO{}
		r.gro.stride[0] = 2
		src, p := r.take()
		if src != r.peer || len(p) != 2 || r.gro.source != src {
			t.Fatal("lost record source")
		}
		if drop {
			r.erase()
		} else {
			src, p = r.take()
			if src != r.peer || len(p) != 1 {
				t.Fatal("changed final segment")
			}
			r.wipe()
		}
		if r.gro.source.IsValid() || r.gro.offset != 0 {
			t.Fatal("source survived record")
		}
		r.group(false)
		src, p = r.take()
		if src == r.peer || len(p) != 3 {
			t.Fatal("foreign record inherited address")
		}
		r.wipe()
	}
}
func segmentControl(kind, length, size int) []byte {
	ctl := make([]byte, unix.CmsgSpace(length))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&ctl[0]))
	h.Level = unix.SOL_UDP
	h.Type = int32(kind)
	h.SetLen(unix.CmsgLen(length))
	if length == 2 {
		binary.NativeEndian.PutUint16(ctl[unix.CmsgLen(0):], uint16(size))
	} else {
		binary.NativeEndian.PutUint32(ctl[unix.CmsgLen(0):], uint32(size))
	}
	return ctl
}

func TestDesktopGROSegments(t *testing.T) {
	for _, scalar := range []bool{false, true} {
		for _, ip := range []string{"127.0.0.1", "::1"} {
			addr := &net.UDPAddr{IP: net.ParseIP(ip)}
			rx, e := net.ListenUDP("udp", addr)
			if e != nil {
				t.Fatal(e)
			}
			tx, e := net.ListenUDP("udp", addr)
			if e != nil {
				rx.Close()
				t.Fatal(e)
			}
			to := rx.LocalAddr().(*net.UDPAddr)
			peer := tx.LocalAddr().(*net.UDPAddr).AddrPort()
			auth := new(fixedBurstAuthority)
			c := fixedBurstSocket(t.Context(), auth, rx, to.AddrPort(), peer)
			raw, err := rx.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			p := c.packet
			r := p.installFixedReader(raw, peer)
			if r.gro == nil {
				c.Close()
				tx.Close()
				t.Skip("kernel lacks UDP_GRO")
			}
			r.gro.scalar = scalar
			if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			ctrl := segmentControl(unix.UDP_SEGMENT, 2, 1120)
			var body []byte
			for i := range 10 {
				body = append(body, bytes.Repeat([]byte{byte(i + 1)}, 1120)...)
			}
			body = append(body, bytes.Repeat([]byte{11}, 37)...)
			if n, _, err := tx.WriteMsgUDP(body, ctrl, to); err != nil || n != len(body) {
				t.Fatal("send", n, err)
			}
			buf, sizes := fixedOutputSlots()
			n, err := r.read(t.Context(), p, rx, buf, sizes)
			if n != 4 || err != nil || r.gro.offset != 4480 {
				t.Fatal("missing coalesced group", n, err, r.gro.offset)
			}
			var joined []byte
			for i := range n {
				joined = append(joined, buf[i][:sizes[i]]...)
			}
			// Expired deadlines do not eat a pending packet.
			p.socket.readUntil = time.Now().Add(-time.Second)
			if n, err := c.Read(buf[0]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("deadline", n, err)
			}
			p.socket.readUntil = time.Time{}
			n, err = c.Read(buf[0])
			if err != nil || n != 1120 {
				t.Fatal("scalar", n, err)
			}
			joined = append(joined, buf[0][:n]...)
			for _, width := range []int{4, 2} {
				n, err = r.read(t.Context(), p, rx, buf, sizes)
				if n != width || err != nil {
					t.Fatal("ordered suffix", n, err)
				}
				for i := range n {
					joined = append(joined, buf[i][:sizes[i]]...)
				}
			}
			if !bytes.Equal(body, joined) {
				t.Fatal("packet order or short tail changed")
			}
			fixedCheckClean(t, r)
			if _, _, err := tx.WriteMsgUDP(body, ctrl, to); err != nil {
				t.Fatal(err)
			}
			if n, err = c.Read(buf[0]); n != 1120 || err != nil {
				t.Fatal("first before cancellation", n, err)
			}
			cancelled, stop := context.WithCancel(context.Background())
			stop()
			if n, err = r.read(cancelled, p, rx, buf, sizes); n != 0 || !errors.Is(err, net.ErrClosed) {
				t.Fatal("cancelled", n, err)
			}
			fixedCheckClean(t, r)
			c.Close()
			tx.Close()
		}
	}
}

func TestDesktopGROMalformedAndForeign(t *testing.T) {
	for _, what := range []string{"foreign", "truncated", "duplicate", "long", "short", "zero", "control"} {
		c, r, u, k := fixedTransfer(t)
		r.gro = &desktopUDPGRO{}
		p, n := fixedOutputSlots()
		calls := 0
		k.load = func() error {
			calls++
			r.group(true)
			m := &r.frames[1]
			for i := 0; i < r.end; i++ {
				r.frames[i].header.SetControllen(0)
			}
			ctl := segmentControl(unix.UDP_GRO, 4, 2)
			switch what {
			case "foreign":
				r.names[1][3] ^= 1
			case "truncated":
				m.header.Flags = unix.MSG_CTRUNC
			case "duplicate":
				ctl = append(ctl, ctl...)
			case "long":
				ctl = segmentControl(unix.UDP_GRO, 4, 6)
			case "short":
				ctl = segmentControl(unix.UDP_GRO, 2, 1)
			case "zero":
				ctl = segmentControl(unix.UDP_GRO, 4, 0)
			case "control":
				ctl = ctl[:unix.CmsgLen(0)-1]
			}
			m.header.SetControllen(copy(r.gro.control[1][:], ctl))
			return nil
		}
		m, e := r.read(t.Context(), c.packet, u, p, n)
		if what == "foreign" {
			if e != nil || m != 3 || p[0][1] != 0 || p[1][1] != 2 || p[2][1] != 3 {
				t.Fatal("foreign record or lost valid suffix", m, e)
			}
		} else if m != 0 || e == nil || p[0][0] != 0 {
			t.Fatal("unverified aggregate released", what)
		}
		if calls != 1 {
			t.Fatal("unexpected second receive")
		}
		fixedCheckClean(t, r)
		c.packet.socket.cancel()
	}
}
