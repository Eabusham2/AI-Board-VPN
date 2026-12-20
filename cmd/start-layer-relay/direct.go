package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	dtlsnet "github.com/pion/dtls/v4/pkg/net"
	"router-vpn/internal/directaes"
)

type serviceMap map[uint16]string

// The destination address is never supplied over the network. Each launch is
// scoped to a single device and its provisioned service ports.
func allowedServices(configured []int, extra string) (serviceMap, error) {
	if extra != "" {
		if len(configured) != 0 {
			return nil, errors.New("conflicting direct AES service lists")
		}
		for _, text := range strings.Split(extra, ",") {
			n, err := strconv.Atoi(text)
			if err != nil || strconv.Itoa(n) != text {
				return nil, errors.New("invalid direct AES service port")
			}
			configured = append(configured, n)
		}
	}
	if len(configured) > 32 {
		return nil, errors.New("too many direct AES services")
	}
	result := make(serviceMap, len(configured))
	for _, port := range configured {
		if port < 1 || port > 65535 || result[uint16(port)] != "" {
			return nil, errors.New("invalid or duplicate direct AES service")
		}
		result[uint16(port)] = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	return result, nil
}

// Both the primary launcher and the enrollment projection emit the UDP
// services in WG, AWG, Hysteria2, Naive, Rosenpass order. Select only a
// member of the validated map. The hint can never authorize a destination.
func quicBurstPort(ports []int, extra string, allowed serviceMap) uint16 {
	return pairedBurstPort(ports, extra, allowed, 2)
}

func pairedBurstPort(ports []int, extra string, allowed serviceMap, index int) uint16 {
	if len(allowed) != 5 || index < 0 || index > 3 {
		return 0
	}
	var port int
	if len(ports) == 5 && extra == "" {
		port = ports[index]
	} else if len(ports) == 0 && extra != "" {
		parts := strings.Split(extra, ",")
		if len(parts) != 5 {
			return 0
		}
		n, err := strconv.Atoi(parts[index])
		if err != nil || strconv.Itoa(n) != parts[index] {
			return 0
		}
		port = n
	}
	if port < 1 || port > 65535 || allowed[uint16(port)] == "" {
		return 0
	}
	return uint16(port)
}

type directServer struct {
	burstPorts [4]uint16
	key        [32]byte
	tcp, udp   serviceMap
}

func directConfig(cfg relayConfig, source singBoxConfig) (*directServer, error) {
	if cfg.mode != "server" {
		return nil, nil
	}
	tcp, err := allowedServices(source.DirectTCP, cfg.directTCP)
	if err != nil {
		return nil, err
	}
	udp, err := allowedServices(source.DirectUDP, cfg.directUDP)
	if err != nil {
		return nil, err
	}
	if len(tcp)+len(udp) == 0 {
		return nil, nil
	}
	if _, port, err := net.SplitHostPort(cfg.listen); err != nil {
		return nil, err
	} else {
		for _, services := range []serviceMap{tcp, udp} {
			if n, _ := strconv.Atoi(port); services[uint16(n)] != "" {
				return nil, errors.New("direct AES cannot target its own listener")
			}
		}
	}
	for _, ss := range append(source.Inbounds, source.Outbounds...) {
		if strings.EqualFold(strings.TrimSpace(ss.Type), "shadowsocks") {
			key, err := directaes.Seed(ss.Password)
			if err != nil {
				return nil, err
			}
			return &directServer{key: key, tcp: tcp, udp: udp, burstPorts: [4]uint16{
				pairedBurstPort(source.DirectUDP, cfg.directUDP, udp, 0),
				pairedBurstPort(source.DirectUDP, cfg.directUDP, udp, 1),
				quicBurstPort(source.DirectUDP, cfg.directUDP, udp),
				pairedBurstPort(source.DirectUDP, cfg.directUDP, udp, 3),
			}}, nil
		}
	}
	return nil, errors.New("missing direct AES key source")
}

// No buffered reader may consume the opening bytes of the next TLS record.
// Every legacy byte inspected here is replayed to the original XOR reader.
func (d *directServer) classify(c net.Conn) (io.Reader, bool) {
	if d == nil || len(d.tcp) == 0 {
		return c, false
	}
	var head [len(directaes.Preface)]byte
	if c.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		return nil, true
	}
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return nil, true
	}
	if c.SetReadDeadline(time.Time{}) != nil {
		return nil, true
	}
	if string(head[:]) == directaes.Preface {
		d.serveTCP(c)
		return nil, true
	}
	return io.MultiReader(bytes.NewReader(head[:]), c), false
}

func (d *directServer) serveTCP(raw net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	secure, err := directaes.Server(ctx, raw, d.key, false)
	if err != nil {
		return
	}
	defer secure.Close()
	var selector [2]byte
	if secure.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	if _, err = io.ReadFull(secure, selector[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(selector[:])
	target, ok := d.tcp[port]
	if !ok {
		return
	}
	out, err := net.DialTimeout("tcp4", target, 10*time.Second)
	if err != nil {
		return
	}
	defer out.Close()
	// The paired Naive service is the only grant with TCP and UDP on the
	// same port. Keep TCP-only destinations on their original socket policy.
	if d.udp[port] == target {
		boundRelayQueues(raw, out)
	}
	left, right := &idleConn{secure}, &idleConn{out}
	var group sync.WaitGroup
	group.Add(2)
	pipe := func(dst, src *idleConn) {
		defer group.Done()
		if _, err := io.Copy(dst, src); err != nil {
			abortPair(left, right)
			return
		}
		closeWrite(dst)
	}
	go pipe(left, right)
	pipe(right, left)
	group.Wait()
}

// Keep one read owner for the shared port. Only tagged records enter Pion.
// Its listener writes replies directly to the same bound socket.
type sharedUDP struct {
	*net.UDPConn
	packet   [65535]byte
	legacy   func([]byte, *net.UDPAddr)
	previous *v1Socket
}

func (p *sharedUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.ReadFromUDP(p.packet[:])
		if err != nil {
			return 0, nil, err
		}
		if data, ok := bytes.CutPrefix(p.packet[:n], []byte(directaes.PacketPreface)); ok {
			if len(data) < directaes.PacketOverhead || len(data) > len(b) || data[0] != 0x80 || data[1] != 96 {
				continue
			}
			return copy(b, data), addr, nil
		}
		if old, ok := bytes.CutPrefix(p.packet[:n], []byte(directaes.Preface)); ok {
			p.previous.offer(old, addr)
			continue
		}
		body, ok := bytes.CutPrefix(p.packet[:n], []byte(directaes.PacketControlPreface))
		if !ok {
			p.legacy(p.packet[:n], addr)
			continue
		}
		if len(body) == 0 || len(body) > len(b) || body[0]&0xc0 == 0x80 {
			continue
		}
		return copy(b, body), addr, nil
	}
}

func (d *directServer) acceptUDP(socket *sharedUDP) error {
	// Pion requires every peer on an SRTP-enabled listener to offer SRTP.
	// One socket reader separates the two authenticated protocol versions.
	dtlsnet.PacketBufferRingbufferSize = 128
	socket.previous = newV1Socket(socket.UDPConn)
	prior, err := directaes.ListenLegacyUDP(socket.previous, d.key)
	if err != nil {
		return err
	}
	current, err := directaes.ListenUDP(socket, d.key)
	if err != nil {
		_ = prior.Close()
		return err
	}
	slots := make(chan struct{}, maxUDPSessions)
	pending := make(chan struct{}, 16)
	stopped := make(chan error, 2)
	for _, l := range []net.Listener{prior, current} {
		go func() { stopped <- d.acceptProfile(l, slots, pending) }()
	}
	err = <-stopped
	_ = prior.Close()
	_ = current.Close()
	<-stopped
	return err
}

func (d *directServer) acceptProfile(listener net.Listener, slots, pending chan struct{}) error {
	for {
		raw, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			raw.Close()
			continue
		}
		select {
		case pending <- struct{}{}:
		default:
			<-slots
			raw.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			secure, err := directaes.Server(ctx, raw, d.key, true)
			cancel()
			<-pending
			if err != nil {
				return
			}
			d.serveUDP(secure)
		}()
	}
}

// Treat these as scheduling hints only after the service map lookup.
func (d *directServer) directWireGuardPort(port uint16) bool {
	return port != 0 && (port == d.burstPorts[0] || port == d.burstPorts[1])
}

func (d *directServer) serveUDP(c net.Conn) {
	defer c.Close()
	buf := make([]byte, directaes.MaxDatagram)
	if c.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	n, err := c.Read(buf)
	if err != nil || n < 2 {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	target, ok := d.udp[port]
	if !ok {
		return
	}
	// Only WireGuard and AWG use the packet relay feedback path.
	// Never select an upstream from the scheduling hint.
	wireguard := d.directWireGuardPort(port)
	up, err := dialPacketService(target, wireguard)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err = up.Write(buf[2:n]); err != nil {
		return
	}
	// Each authenticated session owns a single upstream tuple. Expiry in
	// either direction joins both loops; service changes require a new session.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer c.Close()
		var burstPort uint16
		for _, hint := range d.burstPorts {
			if hint == port {
				burstPort = port
				break
			}
		}
		if relayServiceReplies(c, up, burstPort, wireguard) {
			return
		}
		reply := make([]byte, directaes.MaxDatagram+1)
		for {
			if up.SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
				return
			}
			n, err := up.Read(reply)
			if err != nil || n > directaes.MaxDatagram {
				return
			}
			if _, err = c.Write(reply[:n]); err != nil {
				return
			}
		}
	}()
	pump := requestWriter(c, up, port)
	for {
		if c.SetReadDeadline(time.Now().Add(idleTimeout)) != nil {
			break
		}
		n, err = c.Read(buf)
		if err != nil || n < 2 || binary.BigEndian.Uint16(buf[:2]) != port {
			break
		}
		if err = pump(buf[2:n]); err != nil {
			break
		}
	}
	_ = up.Close()
	_ = c.Close()
	<-done
}
