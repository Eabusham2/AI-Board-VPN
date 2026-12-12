//go:build !linux || android

package main

import "net"

func relayPacketReplies(c, up net.Conn) bool { return false }
