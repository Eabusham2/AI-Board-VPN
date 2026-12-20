//go:build linux && !android

package main

import (
	"golang.org/x/sys/unix"
	"net"
)

const speedLabHasAllTCPFields = true

func (f *speedLabTCPFlow) observe(tcp *net.TCPConn) bool {
	raw, err := tcp.SyscallConn()
	if err != nil {
		return false
	}
	var info *unix.TCPInfo
	var readErr error
	if err := raw.Control(func(fd uintptr) {
		info, readErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || readErr != nil || info == nil {
		return false
	}
	f.Samples++
	f.RTTUs = info.Rtt
	f.RTTVarUs = info.Rttvar
	f.SendMSS = info.Snd_mss
	f.ReceiveMSS = info.Rcv_mss
	f.ReceiveSpace = info.Rcv_space
	f.PeakLost = max(f.PeakLost, info.Lost)
	f.Retransmits = info.Total_retrans
	return true
}
