//go:build !linux || android

package main

import "net"

func boundRelayQueues(client, backend net.Conn) {}

func relayPacketReplies(c, up net.Conn) bool { return false }
