//go:build linux && !android && !arm64 && !amd64

package main

import (
	"golang.org/x/net/ipv4"
	"net"
	"router-vpn/internal/directaes"
)

func connectedReplyReader(u *net.UDPConn, _ *directaes.ReplyBuffers) func([]ipv4.Message, int) (int, error) {
	return ipv4.NewPacketConn(u).ReadBatch
}
