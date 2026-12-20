//go:build darwin && !ios

package main

import (
	"math"
	"net"

	"golang.org/x/sys/unix"
)

// Darwin reports retransmitted packets on the actual TCP socket, but not
// Linux's peak-loss or receive-MSS fields. Keep that distinction visible.
const speedLabHasAllTCPFields = false

func (f *speedLabTCPFlow) observe(tcp *net.TCPConn) bool {
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false
	}
	var info *unix.TCPConnectionInfo
	var readErr error
	if err = raw.Control(func(fd uintptr) {
		info, readErr = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	}); err != nil || readErr != nil || info == nil {
		return false
	}
	f.Samples++
	f.SendMSS = info.Maxseg
	f.RTTUs = uint32(min(uint64(info.Srtt)*1000, math.MaxUint32))
	f.Retransmits = uint32(min(info.Txretransmitpackets, uint64(math.MaxUint32)))
	return true
}
