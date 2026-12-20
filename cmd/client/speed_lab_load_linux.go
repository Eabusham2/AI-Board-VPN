//go:build linux && !android

package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const speedLabWideDownloads = true

// The transfer client is private to one direction. Keep its existing dialer,
// TLS verification and route owner. Separate HTTP/1.1 connections expose
// overlapping flows to the tunnel instead of multiplexing them on one socket.
func speedLabBulkContext(ctx context.Context, client *http.Client) (context.Context, *speedLabLoad) {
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
	if ctx.Value(speedLabStabilityKey{}) != true {
		return ctx, nil
	}
	m := &speedLabLoad{active: make(map[*net.TCPConn]*speedLabTCPFlow), started: time.Now(), cpu: controllerCPUTime()}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: m.gotConn}), m
}

type speedLabLoad struct {
	mu          sync.Mutex
	active      map[*net.TCPConn]*speedLabTCPFlow
	flows       []*speedLabTCPFlow
	unavailable bool
	started     time.Time
	cpu         time.Duration
}

func controllerCPUTime() time.Duration {
	var r unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &r) != nil {
		return -1
	}
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}

// Ignore proxy wrappers that do not expose the actual TCP connection. Never
// open an unprotected substitute connection or attribute host-wide counters.
func (m *speedLabLoad) gotConn(info httptrace.GotConnInfo) {
	c := info.Conn
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	tcp, ok := c.(*net.TCPConn)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !ok || tcp == nil {
		m.unavailable = true
		return
	}
	if _, found := m.active[tcp]; found {
		return
	}
	// Bound storage even if a peer closes every response and forces redials.
	if len(m.flows) >= 64 {
		m.unavailable = true
		return
	}
	f := new(speedLabTCPFlow)
	m.active[tcp] = f
	m.flows = append(m.flows, f)
	if !f.observe(tcp) {
		m.unavailable = true
	}
}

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

func (m *speedLabLoad) sample() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for c, flow := range m.active {
		if !flow.observe(c) {
			m.unavailable = true
			delete(m.active, c)
		}
	}
	for _, flow := range m.flows {
		if flow.Retransmits > 0 || flow.PeakLost > 0 {
			return true
		}
	}
	return false
}

func (m *speedLabLoad) result() *speedLabLocalStats {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	result := &speedLabLocalStats{Partial: m.unavailable || len(m.flows) == 0}
	for _, f := range m.flows {
		if f.Samples > 0 {
			result.Flows = append(result.Flows, *f)
		}
	}
	if cpu, elapsed := controllerCPUTime(), time.Since(m.started); m.cpu >= 0 && cpu >= m.cpu && elapsed > 0 {
		percent := round3(100 * float64(cpu-m.cpu) / float64(elapsed))
		result.ControllerCPUPercent = &percent
	}
	return result
}
