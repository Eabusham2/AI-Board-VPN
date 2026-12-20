//go:build darwin && !ios

package mobiletor

import (
	"net"
	"syscall"
	"testing"
)

func TestDarwinDatagramHeadroom(t *testing.T) {
	s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw, err := s.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	get := func() int {
		t.Helper()
		var n int
		var e error
		if x := raw.Control(func(fd uintptr) { n, e = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF) }); x != nil || e != nil {
			t.Fatal("socket observation", x, e)
		}
		return n
	}
	original := get()
	DarwinDatagramHeadroom(raw)
	after := get()
	DarwinDatagramHeadroom(raw)
	if after < original || get() != after {
		t.Fatal("unexpected socket resizing")
	}
	t.Logf("receive capacity %d -> %d bytes", original, after)
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	DarwinDatagramHeadroom(raw)
	DarwinDatagramHeadroom(nil)
}
