//go:build linux && !android

package main

import (
	"encoding/binary"
	"net"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"router-vpn/internal/directaes"
)

// Only the relay's connected, loopback-only upstream is eligible. The public
// listener retains its unmodified version dispatch and socket settings.
func enableReplyGRO(u *net.UDPConn) bool {
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	var applied bool
	err = raw.Control(func(fd uintptr) { applied = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil })
	return err == nil && applied
}

func replySegment(m *ipv4.Message) (int, bool) {
	if m.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || m.NN < 0 || m.NN > len(m.OOB) || m.N < 0 || m.N > 65535 {
		return 0, false
	}
	step := m.N
	seen := false
	for control := m.OOB[:m.NN]; len(control) > 0; {
		hdr, data, next, e := unix.ParseOneSocketControlMessage(control)
		if e != nil {
			return 0, false
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO {
			if seen || len(data) != 4 {
				return 0, false
			}
			seen = true
			step = int(binary.NativeEndian.Uint32(data))
			if step <= 0 || step > m.N {
				return 0, false
			}
		}
		control = next
	}
	return step, step <= directaes.MaxDatagram
}

// Two large buffers feed the existing output slots. An aggregate is split
// into the original datagrams before encryption, with one tag and one
// sequence number per segment, including the short final segment.
func drainGROReplies(deadline func(time.Time) error, read func([]ipv4.Message, int) (int, error), send func([][]byte) error) bool {
	const width = 65535
	var msgs [2]ipv4.Message
	var bufs [2][]byte
	var frames [directaes.MaxReplyBatch][]byte
	store := make([]byte, 2*width)
	defer clear(store)
	for i := range msgs {
		bufs[i] = store[i*width : (i+1)*width : (i+1)*width]
		msgs[i].Buffers = bufs[i : i+1 : i+1]
		msgs[i].OOB = make([]byte, unix.CmsgSpace(4))
	}
	for {
		if deadline(time.Now().Add(idleTimeout)) != nil {
			return true
		}
		for i := range msgs {
			msgs[i].N = -1
			msgs[i].NN = 0
			msgs[i].Flags = 0
			msgs[i].Addr = nil
		}
		n, err := read(msgs[:], 0)
		if n <= 0 || n > len(msgs) {
			return true
		}
		count := 0
		for i := 0; i < n; i++ {
			m := &msgs[i]
			size, ok := replySegment(m)
			if !ok {
				return true
			}
			for pos := 0; ; {
				end := min(pos+size, m.N)
				frames[count] = bufs[i][pos:end:end]
				count++
				if count == len(frames) {
					if send(frames[:count]) != nil {
						return true
					}
					count = 0
				}
				if end == m.N {
					break
				}
				pos = end
			}
		}
		if count != 0 && send(frames[:count]) != nil {
			return true
		}
		// Never fall back to a non-control-aware read while GRO is active.
		if err != nil {
			return true
		}
	}
}
