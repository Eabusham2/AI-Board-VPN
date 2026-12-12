//go:build linux && !android

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"golang.org/x/net/ipv4"
	"router-vpn/internal/directaes"
)

// Forward only authenticated records already available to the sole reader.
// The connected upstream is fixed by the device-specific service map.
func requestWriter(c, up net.Conn, port uint16) func([]byte) error {
	plain := func(buf []byte) error {
		n, e := up.Write(buf)
		if e == nil && n != len(buf) {
			return io.ErrShortWrite
		}
		return e
	}
	u, ok := up.(*net.UDPConn)
	if !ok {
		return plain
	}
	a, ok := u.RemoteAddr().(*net.UDPAddr)
	if !ok || a == nil || !a.IP.IsLoopback() || a.Port != int(port) {
		return plain
	}
	ready := directaes.NewReadyRequests(c, port)
	if ready == nil {
		return plain
	}
	send := replySender(a, nil, ipv4.NewPacketConn(u).WriteBatch)
	forward := func(packets [][]byte) error {
		// An empty service datagram is valid. The shared ciphertext
		// batch sender requires nonempty records, so use scalar writes
		// for the whole group if one of them is empty.
		batch := len(packets) > 1
		for _, packet := range packets {
			if len(packet) == 0 {
				batch = false
				break
			}
		}
		n := 0
		if batch {
			var err error
			n, err = send(context.Background(), packets)
			if err != nil && !errors.Is(err, syscall.EINVAL) {
				return err
			}
		}
		// A partial write consumes only its accepted prefix.
		for _, p := range packets[n:] {
			if err := plain(p); err != nil {
				return err
			}
		}
		return nil
	}
	return func(buf []byte) error { return ready(buf, forward) }
}
