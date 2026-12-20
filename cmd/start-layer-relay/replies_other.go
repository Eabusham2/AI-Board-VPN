//go:build !linux || android

package main

import (
	"net"
	"time"
)

func requestWriter(c, up net.Conn, port uint16) func([]byte) error {
	return func(b []byte) error { _, e := up.Write(b); return e }
}
func boundRelayQueues(client, backend net.Conn) {}

func relayServiceReplies(c, up net.Conn, burstPort uint16, tunnel bool) bool { return false }

func configureLocalReplies(*net.UDPConn, *directServer) bool                        { return false }
func localWhiteningReplies(*net.UDPConn, *net.UDPConn, *net.UDPAddr, [32]byte) bool { return false }

func dialPacketService(target string, _ bool) (net.Conn, error) {
	return net.DialTimeout("udp4", target, 5*time.Second)
}
