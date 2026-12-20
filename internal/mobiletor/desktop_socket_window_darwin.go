//go:build darwin && !ios

package mobiletor

import (
	"net/netip"
	"syscall"
)

// DarwinDatagramHeadroom reserves space for a receive scheduling burst on
// this UDP socket only. The OS still allocates data as it arrives. Never
// shrink a larger kernel grant, change a system limit or delay packet reads.
func DarwinDatagramHeadroom(raw syscall.RawConn) {
	if raw == nil {
		return
	}
	_ = raw.Control(func(handle uintptr) {
		fd := int(handle)
		if kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE); err != nil || kind != syscall.SOCK_DGRAM {
			return
		}
		current, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil || current <= 0 {
			return
		}
		for size := 4 << 20; size > current; size /= 2 {
			if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, size) == nil {
				return
			}
		}
	})
}

// The broker calls this hook only on newly admitted, connected transports.
// No application, imported relay, or peer-discovery socket can install it.
// Darwin needs no periodic reads of socket state after acquisition.
func (p *DesktopDarwinSocketPolicy) receivePressure(peer netip.AddrPort, raw syscall.RawConn) func() {
	if p != nil && p.options.permits("udp", peer) {
		DarwinDatagramHeadroom(raw)
	}
	return nil
}
