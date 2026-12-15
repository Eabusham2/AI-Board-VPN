//go:build !linux || android

package main

import "net"

func requestWriter(c, up net.Conn, port uint16) func([]byte) error {
	return func(b []byte) error { _, e := up.Write(b); return e }
}
func boundRelayQueues(client, backend net.Conn) {}

func relayPacketReplies(c, up net.Conn, burstPort uint16) bool { return false }

func configureLocalReplies(*net.UDPConn, *directServer) bool                        { return false }
func localWhiteningReplies(*net.UDPConn, *net.UDPConn, *net.UDPAddr, [32]byte) bool { return false }
