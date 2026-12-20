//go:build darwin && !ios

package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptrace"
	"testing"
	"time"
)

func TestMacBulkSocketsOnlyObserveWhenRequested(t *testing.T) {
	client := newSpeedLabHTTPClient(time.Second)
	tr := client.Transport.(*http.Transport)
	ctx := context.Background()
	next, m := speedLabBulkContext(ctx, client)
	if next != ctx || m != nil || httptrace.ContextClientTrace(next) != nil || m.sample() || m.result() != nil {
		t.Fatal("unexpected live sampling")
	}
	if tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || tr.Proxy != nil {
		t.Fatal("overlapping loads must use separate secured sockets")
	}
	original := new(http.Protocols)
	original.SetHTTP2(true)
	tr.Protocols = original
	speedLabBulkContext(ctx, client)
	if tr.Protocols != original || !tr.Protocols.HTTP2() {
		t.Fatal("overwrote captured transport policy")
	}
	ctx = context.WithValue(ctx, speedLabStabilityKey{}, true)
	next, m = speedLabBulkContext(ctx, newSpeedLabHTTPClient(time.Second))
	trace := httptrace.ContextClientTrace(next)
	if m == nil || trace == nil || trace.GotConn == nil {
		t.Fatal("missing opt-in observer")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientConn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()
	peer, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	for i := 0; i < 2; i++ {
		trace.GotConn(httptrace.GotConnInfo{Conn: clientConn})
	}
	m.sample()
	result := m.result()
	if !result.Partial || len(result.Flows) != 1 || result.Flows[0].Samples < 2 || result.Flows[0].SendMSS == 0 {
		t.Fatal("missing or duplicated Mac flow")
	}
}
