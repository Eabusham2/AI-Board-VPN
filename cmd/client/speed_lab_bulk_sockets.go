package main

import "net/http"

// The transfer client is private to one direction. Keep its existing dialer,
// TLS verification and route owner. Separate HTTP/1.1 connections expose
// overlapping flows to the tunnel instead of multiplexing them on one socket.
func useSpeedLabBulkSockets(client *http.Client) {
	var transport *http.Transport
	switch t := client.Transport.(type) {
	case *http.Transport:
		transport = t
	case *speedLabTunnelTransport:
		transport = t.transport
	}
	if transport != nil && transport.Protocols == nil && transport.TLSNextProto == nil {
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		transport.Protocols = protocols
	}
}
