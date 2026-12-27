#!/usr/bin/env python3
"""Build the full, exactly pinned server CLI with masked UDP batching.

Only owned copies and two pinned, temporary Go overlays are patched. The canonical image keeps the original
checksum-verified libcronet.so and release license. No live runtime is started.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('server_hy2_policy', ROOT/'deploy/prepare-hysteria2-deadlines.py')
POLICY = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(POLICY)
CORE = '36c518d82febfc36a2ce65ab5557ab14948e9afa'
VERSION = '1.14.7'
TOOLCHAIN = 'go1.26.11'
INSTALLER_SHA256 = 'bd6c98664579071e3c3dacccca684ac47c2cb04762402131b4a0a717c6f687ab'
TARGETS = ('linux/amd64', 'linux/arm64')
TAGS = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego'
SHARED_LDFLAGS = '-X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0'
MAX_BINARY = 200 * 1024 * 1024
SOURCE_INPUTS = {
    'go.mod': '7474d73a63c67cf73253f7d3bd771deecbc096d3fa939bd365480e4d04cb2c21',
    'go.sum': 'dfc0142498cdc87a404f764348e61f21bf2406b20ebe27d85ec566835ae02162',
    'constant/version.go': '127973f39452f1160c1f43bd3a7c711f1b0578e834cab543e0bf003f1bedcffc',
    'release/DEFAULT_BUILD_TAGS': '82e10e608ca6e958c9d7fe1f4a523b151e6c25407682264e2434a081e108befa',
    'release/LDFLAGS': 'd0a3a04eb9ac5f3018978515e4864ba61cca69d9a99101d11d7970e537a1991d',
    'LICENSE': '650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c',
}
QUIC = {
    'module': 'github.com/sagernet/quic-go', 'version': 'v0.61.0-sing-box-mod.16',
    'sum': 'h1:lbYSW7JcDaNnBKIc6x4c8FHGrQXQ9i5DuYXQrzbe5QA=',
    'copy': 'routervpn-server-quic-packet-transform',
    'guards': {'sys_conn.go': 'ead513686887d6560d36a2b81807a14b89e78581',
               'sys_conn_oob.go': '6de32e129825996101430d74bbb58adacb8dc312',
               'send_conn.go': '48a9b7e4c391f25a3a70379727f31691d82273cd'},
    'patches': POLICY.QUIC_PACKET_TRANSFORM_PATCHES,
    'extra': {'routervpn_packet_transform.go': 'quic_packet_transform.go.tmpl'},
}
HY2 = {
    'module': 'github.com/sagernet/sing-quic',
    'version': 'v0.7.2-0.20261130061349-ffca1ff8aeb0',
    'sum': 'h1:Oc4PALE0jEbB+OBO2gNiku7msKj/Ia/Jnkap0xNFixs=',
    'copy': 'routervpn-server-hysteria2-packet-transform',
    'guards': {POLICY.SALAMANDER: '7769e7a9da062c983923b254c9110dd134ddc601'},
    'patches': {POLICY.SALAMANDER: POLICY.SALAMANDER_READ_CAPACITY_PATCHES},
    'extra': {'hysteria2/routervpn_salamander_transform.go': 'salamander_packet_transform.go.tmpl'},
}
# In the Linux server, let the original Go descriptor poller handle
# pressure before entering the kernel send path. The callback retains
# its close, deadline, EAGAIN, EINTR, GSO and ECN semantics.
QUIC['patches'] = dict(QUIC['patches'])
QUIC['patches']['sys_conn_oob.go'] += ((
    '''	err := c.sysConn.Write(func(fd uintptr) bool {
		for {
			n, sendErr = unix.SendmsgN(int(fd), b, oob, sockaddr, 0)''',
    '''	err := c.sysConn.Write(func(fd uintptr) bool {
		if len(b) != 0 && !remoteUDPAddr.IP.IsLoopback() {
			events := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
			if nReady, pollErr := unix.Poll(events[:], 0); pollErr == nil && nReady == 0 {
				return false
			}
		}
		for {
			n, sendErr = unix.SendmsgN(int(fd), b, oob, sockaddr, 0)''',
),)
MODULES = (QUIC, HY2)

# Keep the tracked socket owner, original UoT framing and SS writer.
# Buffer only authenticated local replies between the two existing endpoints.
MAX_RX = {
    'guards': {
        'common/uot/router.go': '98c6d608f330686aa1b70ece8e592dd6efc3ca03',
        'common/listener/listener.go': '1e47610ba6c577826c12a8f948e3d3333ca00475',
        'common/listener/listener_udp.go': 'd28a50136356876bce306be836c3768e01b09d5f',
        'protocol/shadowsocks/inbound.go': '1ae1b5a56e31649c2405e83d343b2eec77d0be08',
        'route/conn.go': '66bdcf0a7a6a98cdf041233ceebb6494c39416d7',
    },
    'patches': {
        'common/uot/router.go': (
            ('	"github.com/sagernet/sing-box/adapter"',
             '''	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"encoding/binary"
	"sync"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing-shadowsocks"'''),
            ('type Router struct {', '''type maxReplyKey struct{}

// An authenticated carrier can reach its own SS service through the
// node's private address. Require both ends of that accepted TCP socket
// and the inner UDP service to be on the same exact address. A LAN peer
// is never sufficient. This selects a reader only, after authentication.
func sameNodeReply(stream net.Conn, metadata adapter.InboundContext, dst M.Socksaddr) bool {
	src := metadata.Source
	if stream == nil || metadata.Inbound != "ss-in" || metadata.User != "" ||
		metadata.LastInbound != "" || metadata.InboundType != C.TypeShadowsocks ||
		!dst.Addr.Is4() || !dst.Addr.IsPrivate() || dst.Port == 0 || dst.Port == 53 || dst.IsDomain() ||
		src.Addr != dst.Addr || src.Port == 0 || src.IsDomain() {
		return false
	}
	local, ok := stream.LocalAddr().(*net.TCPAddr)
	if !ok || local == nil || local.Port < 1024 || local.Port > 65535 || local.Zone != "" ||
		local.AddrPort().Addr().Unmap() != src.Addr {
		return false
	}
	remote, ok := stream.RemoteAddr().(*net.TCPAddr)
	return ok && remote != nil && remote.Zone == "" && remote.Port == int(src.Port) &&
		remote.AddrPort().Addr().Unmap() == src.Addr
}

// A directly attached SS2022 client can select a fixed UDP service at
// this server's own address. Do not treat any other host on the subnet
// as a local target. This is only a reply scheduling hint. The normal
// credentials, service writer, routing, ACL and close policy still apply.
func directLocalService(stream net.Conn, m adapter.InboundContext, dst M.Socksaddr) bool {
	src := m.Source
	if stream == nil || m.Inbound != "ss-in" || m.InboundType != C.TypeShadowsocks ||
		m.User != "" || m.LastInbound != "" || m.Domain != uot.MagicAddress ||
		m.Destination != dst || !dst.Addr.Is4() || !dst.Addr.IsPrivate() || dst.IsDomain() || dst.Port == 0 || dst.Port == 53 || dst.Port == 853 ||
		!src.Addr.Is4() || !src.Addr.IsPrivate() || src.IsDomain() || src.Port == 0 || src.Addr == dst.Addr {
		return false
	}
	local, ok := stream.LocalAddr().(*net.TCPAddr)
	if !ok || local == nil || local.Port < 1024 || local.Port > 65535 || local.Port == int(dst.Port) ||
		local.Zone != "" || local.AddrPort().Addr().Unmap() != dst.Addr {
		return false
	}
	remote, ok := stream.RemoteAddr().(*net.TCPAddr)
	return ok && remote != nil && remote.Zone == "" && remote.Port == int(src.Port) &&
		remote.AddrPort().Addr().Unmap() == src.Addr
}

// Mark only the actual association created from a connected UoT-v2 request
// on the local plugin's authenticated SS2022 service. The ordinary client
// implements a method and a vector writer, but does not implement a service.
func maxRequest(ctx context.Context, stream net.Conn, request uot.Request, metadata adapter.InboundContext) (context.Context, *uot.Conn) {
	packet := uot.NewConn(stream, request)
	dst := request.Destination
	// The Linux MAX launcher addresses the local tunnel on IPv4
	// loopback. Preserve the existing private-peer path for native clients.
	localTunnel := metadata.Inbound == "ss-in" && metadata.User == "" &&
		dst.Addr == netip.AddrFrom4([4]byte{127, 0, 0, 1}) && dst.Port != 53
	if request.IsConnect && (dst.Addr.IsPrivate() || localTunnel) && !dst.Addr.Is4In6() && dst.Addr.Zone() == "" &&
		dst.Port != 0 && !dst.IsDomain() && metadata.InboundType == C.TypeShadowsocks &&
		(metadata.Source.Addr.IsLoopback() || sameNodeReply(stream, metadata, dst) ||
			directLocalService(stream, metadata, dst)) {
		if server, ok := stream.(interface {
			shadowsocks.Service
			N.VectorisedWriter
		}); ok && server.Name() == "2022-blake3-aes-256-gcm" {
			packet.Conn = &maxRecordConn{Conn: stream, writer: server}
			ctx = context.WithValue(ctx, maxReplyKey{}, packet)
		}
	}
	return ctx, packet
}

// Keep the first SS2022 response intact. Serialize both the ordinary
// UoT writer and any complete group of ready replies with the same lock.
// A singleton can use the two bytes reserved inside its buffer class.
type maxRecordConn struct {
	net.Conn
	mu sync.Mutex
	writer N.VectorisedWriter
	started bool
}

func (c *maxRecordConn) WriteVectorised(parts []*buf.Buffer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started {
		c.started = true
		return c.writer.WriteVectorised(parts)
	}
	if len(parts) == 2 && parts[0] != nil && parts[1] != nil && parts[0] != parts[1] {
		prefix, body := parts[0], parts[1]
		if prefix.Len() == 2 && body.Start() >= 2 && body.Len() > 0 && body.Len() <= 65533 &&
			int(binary.BigEndian.Uint16(prefix.Bytes())) == body.Len() {
			copy(body.ExtendHeader(2), prefix.Bytes())
			prefix.Release()
			return c.writer.WriteVectorised(parts[1:])
		}
	}
	return c.writer.WriteVectorised(parts)
}

func (c *maxRecordConn) Upstream() any { return c.Conn }

// Only expose the already-authenticated vector writer to the same packet
// connection. In particular, never unwrap an inactivity timer to get here.
func MAXReplyVectors(ctx context.Context, writer N.PacketWriter) N.VectorisedWriter {
	packet, ok := ctx.Value(maxReplyKey{}).(*uot.Conn)
	if !ok || packet == nil || packet != writer {
		return nil
	}
	stream, ok := packet.Conn.(*maxRecordConn)
	if !ok {
		return nil
	}
	return stream
}

func IsMAXReply(ctx context.Context, conn N.PacketConn, destination M.Socksaddr) bool {
	packet, ok := ctx.Value(maxReplyKey{}).(*uot.Conn)
	if !ok || packet == nil || packet.RemoteAddr() != destination {
		return false
	}
	// Enrolled services have Clash counters. Resolve their ordinary writer
	// for identity only, as CopyPacket does. Never use it to transfer data.
	writer, _ := N.UnwrapCountPacketWriter(conn, nil)
	return writer == packet
}

type Router struct {'''),
            ('		return r.router.RoutePacketConnection(ctx, uot.NewConn(conn, *request), metadata)',
             '''		ctx, packet := maxRequest(ctx, conn, *request, metadata)
		return r.router.RoutePacketConnection(ctx, packet, metadata)'''),
            ('		r.router.RoutePacketConnectionEx(ctx, uot.NewConn(conn, *request), metadata, onClose)',
             '''		ctx, packet := maxRequest(ctx, conn, *request, metadata)
		r.router.RoutePacketConnectionEx(ctx, packet, metadata, onClose)'''),
        ),
        'common/listener/listener.go': (
            ('''	packetOutboundClosed chan struct{}''',
             '''	packetOutboundClosed chan struct{}
	ssReplies            *ssReplyWriter'''),
            ('''	return &Listener{''',
             '''	l := &Listener{'''),
            ('''		tproxy:                   options.TProxy,
	}''',
             '''		tproxy:                   options.TProxy,
	}
	// Only the production single-user Shadowsocks inbound opts in.
	if sender, ok := l.packetHandler.(interface{ WaitForSSReplies() bool }); ok &&
		sender.WaitForSSReplies() && l.threadUnsafePacketWriter && !l.disablePacketOutput {
		l.ssReplies = &ssReplyWriter{listener: l, closed: make(chan struct{})}
	}
	return l'''),
            ('''	l.shutdown.Store(true)''',
             '''	l.shutdown.Store(true)
	if l.ssReplies != nil {
		l.ssReplies.stop()
	}'''),
        ),
        'common/listener/listener_udp.go': (
            ('	"github.com/sagernet/sing-box/common/redir"', '\t"github.com/sagernet/sing-box/common/redir"\n\t"golang.org/x/sys/unix"'),
            ('	batchWriter := sBufio.NewPacketBatchWriter(packetConn)', '''	batchWriter := sBufio.NewPacketBatchWriter(packetConn)
	if l.ssReplies != nil {
		batchWriter = ssPacketWriter(l.udpConn, batchWriter)
	}'''),
            ('''func (l *Listener) ListenUDPWithConfig(listenConfig net.ListenConfig) (net.PacketConn, error) {''',
             '''// Only the tagged single-user SS2022 UDP listener uses this option.
// Size its persistent receive queue in the listener's namespace before
// bind. Retain a caller's custom controls and larger existing settings.
func reserveSSIngress(_, _ string, conn syscall.RawConn) error {
	const request = 4 << 20
	// Buffer sizing is best effort. A kernel without these options
	// must still be able to start the listener with its original size.
	_ = conn.Control(func(fd uintptr) {
		current, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil || current <= 0 || current >= 256<<10 {
			return
		}
		family, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_DOMAIN)
		if err != nil || (family != syscall.AF_INET && family != syscall.AF_INET6) {
			return
		}
		probe, err := syscall.Socket(family, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return
		}
		defer syscall.Close(probe)
		original, err := syscall.GetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil || original != current {
			return
		}
		if syscall.SetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF, request) != nil {
			return
		}
		// Linux reports twice the request. Keep the existing queue if
		// the namespace would grant no additional headroom.
		grant, err := syscall.GetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err == nil && grant > current && grant <= 2*request {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, grant/2)
		}
	})
	return nil
}

func (l *Listener) ListenUDPWithConfig(listenConfig net.ListenConfig) (net.PacketConn, error) {
	if l.ssReplies != nil && listenConfig.Control == nil && !l.tproxy && l.oobPacketHandler == nil {
		listenConfig.Control = reserveSSIngress
	}'''),
            ('''	"syscall"''',
             '''	"sync"
	"syscall"'''),
            ('''	return (*packetWriter)(l)''',
             '''	if l.ssReplies != nil {
		return l.ssReplies
	}
	return (*packetWriter)(l)'''),
            ('''func (l *Listener) loopUDPOut() {''',
             '''func (l *Listener) loopUDPOut() {
	var stopped, cancelled <-chan struct{}
	if writer := l.ssReplies; writer != nil {
		stopped, cancelled = writer.closed, l.ctx.Done()
		defer func() {
			writer.stop()
			l.releasePacketOutbound()
		}()
	}'''),
            ('''		case <-l.packetOutboundClosed:
			l.releasePacketOutbound()''',
             '''		case <-stopped:
			return
		case <-cancelled:
			return
		case <-l.packetOutboundClosed:
			if l.ssReplies == nil {
				l.releasePacketOutbound()
			}'''),
            ('''type packetWriter Listener''',
             '''// Restrict admission to the SS2022 reply loop. It has one ordered writer.
// A whole 128-entry vector can exceed a Linux UDP send grant even when the
// first packet fits. Recheck kernel writability only after spending the
// conservative allowance, never wait for another packet or alter the grant.
type ssReadyWindow struct {
	raw       syscall.RawConn
	output    N.PacketBatchWriter
	remaining int
	disabled  bool
}

func ssPacketWriter(conn *net.UDPConn, writer N.PacketBatchWriter) N.PacketBatchWriter {
	raw, err := conn.SyscallConn()
	if err != nil {
		return writer
	}
	return &ssReadyWindow{raw: raw, output: writer}
}

func (w *ssReadyWindow) room(fd uintptr) bool {
	fds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for {
		n, err := unix.Poll(fds[:], 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			w.disabled = true
			return true
		}
		if n == 0 {
			return false
		}
		if fds[0].Revents&unix.POLLOUT == 0 {
			w.remaining = 1
			return true
		}
		grant, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		if err != nil || grant <= 1 {
			w.disabled = true
			return true
		}
		w.remaining = grant / 2
		return true
	}
}

func (w *ssReadyWindow) WritePacketBatch(frames []*buf.Buffer, peers []M.Socksaddr) error {
	if len(frames) == 0 || len(frames) != len(peers) {
		buf.ReleaseMulti(frames)
		return os.ErrInvalid
	}
	for len(frames) > 0 {
		if !w.disabled && w.remaining < 4096+2*frames[0].Len() {
			if err := w.raw.Write(w.room); err != nil {
				buf.ReleaseMulti(frames)
				return err
			}
		}
		if w.disabled {
			return w.output.WritePacketBatch(frames, peers)
		}
		count := 0
		for _, frame := range frames {
			cost := 4096 + 2*frame.Len()
			if count > 0 && cost > w.remaining {
				break
			}
			w.remaining -= cost
			count++
		}
		// An admitted vector belongs to the underlying batch writer, even on
		// failure. Only unsent entries remain ours. Never retry a sent prefix.
		if err := w.output.WritePacketBatch(frames[:count:count], peers[:count:count]); err != nil {
			buf.ReleaseMulti(frames[count:])
			return err
		}
		frames, peers = frames[count:], peers[count:]
	}
	return nil
}

// Keep one FIFO and its existing batched sender. Backpressure stays in the
// caller, so cipher state and packet counters remain ordered. A temporary
// stall must not return a deadline error and tear down the UDP association.
type ssReplyWriter struct {
	listener *Listener
	closed   chan struct{}
	once     sync.Once
	active   sync.RWMutex
}

func (w *ssReplyWriter) stop() {
	w.once.Do(func() {
		close(w.closed)
		// A send concurrent with close may already have committed. Join
		// those admissions before the consumer frees its final buffers.
		w.active.Lock()
		w.active.Unlock()
	})
}

func (w *ssReplyWriter) WriteIsThreadUnsafe() {}

// The SS service retains the first packet's stub for this association.
// Bind cancellation to that stub, never to the shared listener or socket.
type ssReplyFlow struct {
	writer *ssReplyWriter
	done   <-chan struct{}
}

func (w *ssReplyWriter) WithSSReplyDone(done <-chan struct{}) N.PacketWriter {
	return &ssReplyFlow{writer: w, done: done}
}

func (f *ssReplyFlow) WriteIsThreadUnsafe() {}

func (f *ssReplyFlow) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return f.writer.offer(buffer, destination, f.done)
}

func (w *ssReplyWriter) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	return w.offer(buffer, destination, nil)
}

func (w *ssReplyWriter) offer(buffer *buf.Buffer, destination M.Socksaddr, done <-chan struct{}) error {
	w.active.RLock()
	defer w.active.RUnlock()
	l := w.listener
	if l.shutdown.Load() {
		buffer.Release()
		return os.ErrClosed
	}
	select {
	case <-l.packetOutboundClosed:
		buffer.Release()
		return os.ErrClosed
	case <-done:
		buffer.Release()
		return os.ErrClosed
	case <-w.closed:
		buffer.Release()
		return os.ErrClosed
	case <-l.ctx.Done():
		buffer.Release()
		return l.ctx.Err()
	default:
	}
	packet := N.NewPacketBuffer()
	packet.Buffer = buffer
	packet.Destination = destination
	select {
	case l.packetOutbound <- packet:
		return nil
	default:
	}
	// The FIFO is full. The reader signals its exit independently of the
	// consumer. Close signals w.closed before it waits for admissions.
	var err error
	select {
	case l.packetOutbound <- packet:
		return nil
	case <-done:
		err = os.ErrClosed
	case <-w.closed:
		err = os.ErrClosed
	case <-l.ctx.Done():
		err = l.ctx.Err()
	case <-l.packetOutboundClosed:
		err = os.ErrClosed
	}
	N.PutPacketBuffer(packet)
	buffer.Release()
	return err
}

func (w *ssReplyWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	for index, buffer := range buffers {
		if err := w.WritePacket(buffer, destinations[index]); err != nil {
			// The consumer owns the prefix. WritePacket released the
			// current element. Only the unsent suffix remains ours.
			buf.ReleaseMulti(buffers[index+1:])
			return err
		}
	}
	return nil
}

type packetWriter Listener'''),
        ),
        'protocol/shadowsocks/inbound.go': (
            ('''func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {''',
             '''// Called once, before either copy direction starts. The SS service
// uses this stub only as the encrypted writer for a single NAT session.
func (c *stubPacketConn) BindSSReplyDone(done <-chan struct{}) bool {
	writer, ok := c.PacketWriter.(interface {
		WithSSReplyDone(<-chan struct{}) N.PacketWriter
	})
	if !ok {
		return false
	}
	c.PacketWriter = writer.WithSSReplyDone(done)
	return true
}

// Only normal UDP replies use this writer. TCP and UoT keep their stream.
func (h *Inbound) WaitForSSReplies() bool {
	return h.Tag() == "ss-in" && h.service != nil && h.service.Name() == "2022-blake3-aes-256-gcm"
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {'''),
        ),
        'route/conn.go': (
            ('	"context"', '''	"context"
	"encoding/binary"'''),
            ('	"sync/atomic"', '''	"sync/atomic"
	"syscall"'''),
            ('	"github.com/sagernet/sing-box/common/dialer"',
             '''	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/iponly"'''),
            ('	C "github.com/sagernet/sing-box/constant"',
             '''	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-shadowsocks"'''),
            ('	"github.com/sagernet/sing-box/common/urltest"',
             '''	"github.com/sagernet/sing-box/common/uot"
	"github.com/sagernet/sing-box/common/urltest"'''),
            ('''	"github.com/sagernet/sing/service"''',
             '''	"github.com/sagernet/sing/service"

	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"'''),
            ('''	go m.packetConnectionCopy(ctx, conn, destination, false, &done, onClose)
	go m.packetConnectionCopy(ctx, destination, conn, true, &done, onClose)''',
             '''	if drainSS {
		// UDP NAT has no write deadline. Wake this session's blocked
		// offer on either copy exit or the normal inactivity timeout.
		if owner, ok := common.Cast[interface{ BindSSReplyDone(<-chan struct{}) bool }](conn); ok {
			flow, cancel := context.WithCancel(ctx)
			if owner.BindSSReplyDone(flow.Done()) {
				ctx = flow
				onClose = N.AppendClose(onClose, func(error) { cancel() })
				drainMAX = true
			} else {
				cancel()
			}
		}
	}
	go m.packetConnectionCopy(ctx, conn, destination, false, false, &done, onClose)
	go m.packetConnectionCopy(ctx, destination, conn, true, drainMAX, &done, onClose)'''),
            ('''func (m *ConnectionManager) packetConnectionCopy(ctx context.Context, source N.PacketReader, destination N.PacketWriter, direction bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	_, err := bufio.CopyPacket(destination, source)''',
             '''func (m *ConnectionManager) packetConnectionCopy(ctx context.Context, source, destination N.PacketConn, direction, drainMAX bool, done *atomic.Bool, onClose N.CloseHandlerFunc) {
	var err error
	if direction && drainMAX {
		_, err = copyMAXReplies(ctx, source, destination)
	} else {
		_, err = bufio.CopyPacket(destination, source)
	}'''),
            ('	var udpTimeout time.Duration',
             '''	var drainMAX, drainSS bool
	// The direct outbound has just opened a per-association socket. Do
	// this before either copy goroutine starts, after the normal handshake.
	if !metadata.UDPConnect && !destinationAddress.IsValid() && !metadata.RouteOriginalDestination.IsValid() &&
		!metadata.FakeIP && len(metadata.DestinationAddresses) == 0 {
		if uot.IsMAXReply(ctx, conn, metadata.Destination) {
			drainMAX = m.reserveMAXReplyBurst(this, remotePacketConn)
		} else if isLocalHY2Reply(&metadata) {
			// The private first hop can deliver a full burst while the
			// authenticated QUIC writer is waiting for send credit.
			// Reserve on this direct reply socket only. Do not change
			// this connection's counters, deadline, or forwarding path.
			m.reserveMAXReplyBurst(this, remotePacketConn)
		} else if isLocalSSReply(conn, &metadata) {
			// Confirm this exact raw socket before selecting the bounded reader.
			drainSS = m.reserveMAXReplyBurst(this, remotePacketConn)
		}
	}
	var udpTimeout time.Duration'''),
            ('type trackedPacketConn struct {',
             '''// Native AES and AES+whitening enter the same single-user SS2022 UDP
// service. Its authenticated NAT association is distinct from MAX's UoT
// stream. Check the original writer only for identity, never for I/O.
func isLocalSSReply(conn N.PacketConn, metadata *adapter.InboundContext) bool {
	dst := metadata.Destination
	if metadata.Inbound != "ss-in" || metadata.InboundType != C.TypeShadowsocks ||
		metadata.Network != N.NetworkUDP || metadata.User != "" || metadata.LastInbound != "" ||
		metadata.RouteOutbound != "direct" || metadata.RouteRule != "" || len(metadata.OutboundChain) != 1 ||
		metadata.Protocol == C.ProtocolDNS || metadata.Domain != "" || dst.Port == 0 || dst.Port == 53 ||
		dst.IsDomain() || !dst.Addr.IsPrivate() || dst.Addr.Is4In6() || dst.Addr.Zone() != "" {
		return false
	}
	writer, _ := N.UnwrapCountPacketWriter(conn, nil)
	association, ok := writer.(interface {
		N.PacketConn
		common.WithUpstream
		RemoteAddr() net.Addr
	})
	if !ok || association.LocalAddr() != metadata.Source || association.RemoteAddr() != dst {
		return false
	}
	server, ok := association.Upstream().(interface {
		shadowsocks.Service
		N.PacketWriter
	})
	if !ok || server.Name() != "2022-blake3-aes-256-gcm" {
		return false
	}
	// The client keeps the configured service port and addresses this
	// node's private IP. A different host on the same LAN is not local.
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if ip, ok := address.(*net.IPNet); ok && M.AddrFromIP(ip.IP).Unmap() == dst.Addr {
			return true
		}
	}
	return false
}

// Only grow the existing small receive queues. The requested maximum is
// independent of the original eligibility threshold. Linux reports twice
// the request and can grant less, so use the same per-namespace probe.
const localReplyReadRequest = 1 << 20

// Accept only an authenticated Hysteria2 datagram handed to the
// original direct outbound for a numeric service on this same machine.
func isLocalHY2Reply(m *adapter.InboundContext) bool {
	dst := m.Destination
	if m.Inbound != "hy2-in" || m.InboundType != C.TypeHysteria2 || m.LastInbound != "" ||
		m.Network != N.NetworkUDP || m.RouteOutbound != "direct" || m.RouteRule != "" ||
		len(m.OutboundChain) != 1 || m.Protocol == C.ProtocolDNS || m.Domain != "" ||
		m.UDPConnect || m.RouteOriginalDestination.IsValid() || m.FakeIP || len(m.DestinationAddresses) != 0 ||
		!dst.IsIP() || dst.Port < 1024 || dst.Addr.Is4In6() || dst.Addr.Zone() != "" {
		return false
	}
	if dst.Addr.IsLoopback() {
		return true
	}
	if !dst.Addr.IsPrivate() {
		return false
	}
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range interfaces {
		if local, ok := a.(*net.IPNet); ok && M.AddrFromIP(local.IP).Unmap() == dst.Addr {
			return true
		}
	}
	return false
}

func maxReadRequest(current, limit int) int {
	if current <= 0 || current >= 256<<10 || limit <= current/2 {
		return 0
	}
	return min(localReplyReadRequest, limit)
}

func (m *ConnectionManager) reserveMAXReplyBurst(dialer N.Dialer, remote net.PacketConn) bool {
	direct, ok := dialer.(interface {
		Type() string
		IsEmpty() bool
	})
	if !ok || direct.Type() != C.TypeDirect || !direct.IsEmpty() {
		return false
	}
	udp, owner := maxReplySocket(remote)
	if udp == nil || owner.manager != m {
		return false
	}
	if grant := reserveMAXSocketBurst(udp); grant > 0 {
		owner.replyGrant = grant
	}
	return true
}

func reserveMAXSocketBurst(udp *net.UDPConn) (grant int) {
	raw, err := udp.SyscallConn()
	if err != nil {
		return
	}
	var current int
	var readErr error
	if err := raw.Control(func(fd uintptr) {
		current, readErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); err != nil || readErr != nil {
		return
	}
	// A network namespace may hide rmem_max. Measure the size granted
	// to a new unbound UDP socket in this namespace, without connecting,
	// sending traffic or changing the current socket to a smaller value.
	if current <= 0 || current >= 256<<10 {
		return
	}
	probe, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(probe)
	// Even below the existing ceiling, preserve a nondefault size.
	if initial, err := syscall.GetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF); err != nil || initial != current {
		return
	}
	if syscall.SetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF, localReplyReadRequest) != nil {
		return
	}
	achieved, err := syscall.GetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if size := maxReadRequest(current, achieved/2); err == nil && size > 0 {
		if udp.SetReadBuffer(size) == nil {
			_ = raw.Control(func(fd uintptr) {
				if got, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF); err == nil && got == 2*size && got > current {
					grant = got
				}
			})
		}
	}
	return
}

// Linux accounts SO_RCVBUF at twice the request. Probe in the same
// namespace before raising an owned socket. Never retry or shrink it.
const localReplyPressureRequest = 4 << 20

func growMAXSocketBurst(udp *net.UDPConn, grant int) {
	if grant <= 0 || grant > 2*localReplyReadRequest {
		return
	}
	probe, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer syscall.Close(probe)
	if syscall.SetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF, localReplyPressureRequest) != nil {
		return
	}
	achieved, err := syscall.GetsockoptInt(probe, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if err != nil || achieved <= grant || achieved > 2*localReplyPressureRequest {
		return
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		current, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err == nil && current == grant {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, achieved/2)
		}
	})
}

// Keep one ordered writer and this flow's original 256 KiB allowance.
// A stalled stream may borrow up to another 256 KiB, subject to a process
// limit on all borrowed payload storage. Neither idle flows nor a flow's
// ordinary traffic use shared credits. Jumbo replies pay their pool class.
const (
	maxReplyUnit       = 2048
	maxReplyPrivate    = 128 * maxReplyUnit
	maxReplyLimit      = 2 * maxReplyPrivate
	maxReplySlots      = maxReplyLimit / maxReplyUnit
	maxReplyBurstLimit = 4 << 20
)

var maxReplyBurst = semaphore.NewWeighted(maxReplyBurstLimit)

type maxReplyPacket struct {
	body   *buf.Buffer
	peer   M.Socksaddr
	charge int64
}

type maxReplyDrain struct {
	ctx     context.Context
	ready   chan maxReplyPacket
	options N.ReadWaitOptions
	err     error // published by close(ready)
	pressure func() // only the reader accesses this after startup

	mu     sync.Mutex
	queued int64
	freed  chan struct{} // only allocated if the sole producer has to wait
}

func newMAXReplyDrain(ctx context.Context) *maxReplyDrain {
	return &maxReplyDrain{
		ctx:   ctx,
		ready: make(chan maxReplyPacket, maxReplySlots),
	}
}

// Borrow exactly the part of the new charge above the private allowance.
// Never wait on another association. When shared credits are exhausted,
// local consumption alone can always restore space for a whole datagram.
func (q *maxReplyDrain) reserve(charge int64) error {
	for {
		if err := context.Cause(q.ctx); err != nil {
			return err
		}
		q.mu.Lock()
		next := q.queued + charge
		if q.pressure != nil && next > maxReplyPrivate {
			// The next datagram cannot fit in this flow's private storage.
			// Do not hold queue credits or the mutex across socket syscalls.
			grow := q.pressure
			q.pressure = nil
			q.mu.Unlock()
			if q.ctx.Err() == nil {
				grow()
			}
			continue
		}
		extra := min(charge, next-maxReplyPrivate)
		if next <= maxReplyLimit && (extra <= 0 || maxReplyBurst.TryAcquire(extra)) {
			q.queued = next
			q.mu.Unlock()
			return nil
		}
		if q.freed == nil {
			q.freed = make(chan struct{}, 1)
		}
		freed := q.freed
		q.mu.Unlock()
		select {
		case <-q.ctx.Done():
			return context.Cause(q.ctx)
		case <-freed:
		}
	}
}

// Return the borrowed portion first, even when the oldest packet used
// private space. This keeps outstanding credit equal to the current excess
// for mixed packet sizes and releases it before an association goes idle.
func (q *maxReplyDrain) release(charge int64) {
	q.mu.Lock()
	if extra := min(charge, q.queued-maxReplyPrivate); extra > 0 {
		maxReplyBurst.Release(extra)
	}
	q.queued -= charge
	if q.freed != nil {
		select {
		case q.freed <- struct{}{}:
		default:
		}
	}
	q.mu.Unlock()
}

// The eligibility check and reader must agree on the exact UDP owner.
// IPOnly and trackedPacketConn both mark this reader replaceable. Neither
// socket writes nor close/deadline ownership move to the raw reader.
func maxReplySocket(input any) (*net.UDPConn, *trackedPacketConn) {
	ip, ok := input.(*iponly.PacketConn)
	if !ok || ip == nil || !ip.ReaderReplaceable() {
		return nil, nil
	}
	extended, ok := ip.NetPacketConn.(*bufio.ExtendedPacketConn)
	if !ok || extended == nil {
		return nil, nil
	}
	tracked, ok := extended.PacketConn.(*trackedPacketConn)
	if !ok || tracked == nil || tracked.manager == nil || tracked.element == nil || !tracked.ReaderReplaceable() {
		return nil, nil
	}
	udp, ok := tracked.PacketConn.(*net.UDPConn)
	if !ok || udp == nil || udp.RemoteAddr() != nil {
		return nil, nil
	}
	return udp, tracked
}

type maxReplyRead func([]byte, []byte) (int, int, int, netip.AddrPort, error)

// Only called for the download side of a verified local SS2022 association.
// Never return to ReadPacket after GRO was enabled, even for a short tail.
func maxReplyReader(input N.PacketReader) maxReplyRead {
	udp, _ := maxReplySocket(input)
	if udp == nil {
		return nil
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return nil
	}
	var read maxReplyRead
	_ = raw.Control(func(fd uintptr) {
		if unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil {
			read = udp.ReadMsgUDPAddrPort
		}
	})
	return read
}

// UDP_GRO supplies a native int segment length. With no such control
// message this is one ordinary datagram, including a zero-length packet.
func maxReplyStep(n, flags int, control []byte) (int, error) {
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return 0, io.ErrShortBuffer
	}
	step := 0
	for len(control) != 0 {
		if len(control) < unix.CmsgLen(0) {
			return 0, os.ErrInvalid
		}
		header, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return 0, err
		}
		if header.Level == unix.SOL_UDP && header.Type == unix.UDP_GRO {
			if step != 0 || len(data) != 4 {
				return 0, os.ErrInvalid
			}
			step = int(binary.NativeEndian.Uint32(data))
			if step <= 0 || step > n {
				return 0, os.ErrInvalid
			}
		}
		control = rest
	}
	if step == 0 {
		step = n
	}
	return step, nil
}

func (q *maxReplyDrain) receive(input N.PacketReader) {
	q.receiveFrom(input, maxReplyReader(input))
}

// Reuse the same 64 KiB scratch and ordered reply queue. A single
// kernel read can consume a whole WG/AWG UDP_SEGMENT burst. Split before
// charging queue credits, passing counters or writing any UoT frame.
func (q *maxReplyDrain) receiveFrom(input N.PacketReader, read maxReplyRead) {
	defer close(q.ready)
	scratch := buf.NewSize(65535)
	defer scratch.Release()
	var control [128]byte
	for {
		if err := context.Cause(q.ctx); err != nil {
			q.err = err
			return
		}
		scratch.Reset()
		var peer M.Socksaddr
		var step int
		var err error
		if read == nil {
			peer, err = input.ReadPacket(scratch)
			step = scratch.Len()
		} else {
			var n, nn, flags int
			var addr netip.AddrPort
			n, nn, flags, addr, err = read(scratch.FreeBytes(), control[:])
			if err == nil {
				if n < 0 || n > scratch.FreeLen() || nn < 0 || nn > len(control) || !addr.IsValid() {
					q.err = os.ErrInvalid
					return
				}
				step, err = maxReplyStep(n, flags, control[:nn])
				if err != nil {
					q.err = err
					return
				}
				scratch.Extend(n)
				peer = M.SocksaddrFromNetIP(addr).Unwrap()
			}
		}
		if err != nil {
			if N.IsPacketTooBig(err) {
				continue
			}
			q.err = err
			return
		}
		for payload := scratch.Bytes(); ; {
			size := min(step, len(payload))
			charge := int64(maxReplyUnit)
			for charge < int64(size) {
				charge *= 2
			}
			if err = q.reserve(charge); err != nil {
				q.err = err
				return
			}
			// Two bytes fit inside the already charged size class.
			// Do not grow the pool class, even for short messages.
			headroom := 0
			if size > 1024 && size <= 2046 {
				headroom = 2
			}
			body := buf.NewSize(max(1, size+headroom))
			if headroom > 0 {
				body.Resize(headroom, 0)
			}
			copy(body.Extend(size), payload[:size])
			// One slot minimum per datagram guarantees channel space.
			q.ready <- maxReplyPacket{body, peer, charge}
			if size == len(payload) {
				break
			}
			payload = payload[size:]
		}
	}
}

func (q *maxReplyDrain) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	q.options = options
	return false
}

func (q *maxReplyDrain) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	select {
	case <-q.ctx.Done():
		return nil, M.Socksaddr{}, context.Cause(q.ctx)
	case item, ok := <-q.ready:
		if !ok {
			return nil, M.Socksaddr{}, q.err
		}
		q.release(item.charge)
		if err := context.Cause(q.ctx); err != nil {
			item.body.Release()
			return nil, M.Socksaddr{}, err
		}
		return q.options.Copy(item.body), item.peer, nil
	}
}

func (q *maxReplyDrain) ReadPacket(dst *buf.Buffer) (M.Socksaddr, error) {
	body, peer, err := q.WaitReadPacket()
	if err != nil {
		return M.Socksaddr{}, err
	}
	defer body.Release()
	if body.Len() > dst.FreeLen() {
		return M.Socksaddr{}, io.ErrShortBuffer
	}
	copy(dst.Extend(body.Len()), body.Bytes())
	return peer, nil
}

func (q *maxReplyDrain) discard() {
	for item := range q.ready {
		item.body.Release()
		q.release(item.charge)
	}
}

// The initial authenticated response and each singleton use the original
// UoT path. Gather only packets that have already arrived for this association.
// Each has a two-byte length. The sum fits in a single TLS plaintext record
// with room for the authenticated Shadowsocks length and tag.
const (
	maxVectorPackets  = 8
	maxVectorOverhead = 2
	maxVectorBytes    = 16384 - 34
)

type maxReplyGroup struct {
	*maxReplyDrain
	pending maxReplyPacket
	held    int64
	first   bool
	bodies  [maxVectorPackets]*buf.Buffer
	peers   [maxVectorPackets]M.Socksaddr
}

func (g *maxReplyGroup) close() {
	if g.pending.body != nil {
		g.pending.body.Release()
		g.release(g.pending.charge)
		g.pending = maxReplyPacket{}
	}
	if g.held != 0 {
		g.release(g.held)
		g.held = 0
	}
}

func (g *maxReplyGroup) WaitReadPackets() ([]*buf.Buffer, []M.Socksaddr, error) {
	if g.held != 0 {
		g.release(g.held)
		g.held = 0
	}
	var item maxReplyPacket
	if g.pending.body != nil {
		item, g.pending = g.pending, maxReplyPacket{}
	} else {
		select {
		case <-g.ctx.Done():
			return nil, nil, context.Cause(g.ctx)
		case next, ok := <-g.ready:
			if !ok {
				return nil, nil, g.err
			}
			item = next
		}
	}
	// Like the scalar path, only one in-flight body may be uncharged.
	// Extra vectors keep their original credits until the write returns.
	g.release(item.charge)
	g.bodies[0], g.peers[0] = item.body, item.peer
	total, count := item.body.Len()+maxVectorOverhead, 1
	if !g.first {
		g.first = true
	} else {
	drain:
		for count < min(g.options.BatchSize, maxVectorPackets) && total+maxVectorOverhead <= maxVectorBytes {
			select {
			case next, ok := <-g.ready:
				if !ok {
					break drain
				}
				cost := next.body.Len() + maxVectorOverhead
				if total+cost > maxVectorBytes {
					g.pending = next // carry in FIFO order, still charged
					break drain
				}
				g.bodies[count], g.peers[count] = next.body, next.peer
				g.held += next.charge
				total += cost
				count++
			default:
				break drain // never wait for another datagram
			}
		}
	}
	if err := context.Cause(g.ctx); err != nil {
		buf.ReleaseMulti(g.bodies[:count])
		return nil, nil, err
	}
	return g.bodies[:count], g.peers[:count], nil
}

type maxReplyWriter struct {
	N.PacketWriter
	stream N.VectorisedWriter
}

func (w *maxReplyWriter) WritePacketBatch(bodies []*buf.Buffer, peers []M.Socksaddr) error {
	if len(bodies) == 0 || len(bodies) > maxVectorPackets || len(bodies) != len(peers) {
		buf.ReleaseMulti(bodies)
		return os.ErrInvalid
	}
	var err error
	if len(bodies) == 1 {
		err = w.WritePacket(bodies[0], peers[0])
	} else {
		total := 0
		for _, body := range bodies {
			total += 2 + body.Len()
		}
		if total > maxVectorBytes {
			buf.ReleaseMulti(bodies)
			return io.ErrShortBuffer
		}
		// A stream record is independent of the inner datagram boundaries.
		// The SS writer retains its own nonce and authenticates the entire record.
		frame := buf.NewSize(total)
		for _, body := range bodies {
			binary.BigEndian.PutUint16(frame.Extend(2), uint16(body.Len()))
			copy(frame.Extend(body.Len()), body.Bytes())
		}
		buf.ReleaseMulti(bodies)
		err = w.stream.WriteVectorised([]*buf.Buffer{frame})
	}
	// A failed stream write is terminal. The generic packet batch copier
	// would otherwise count ErrPacketTooBig as a completed transfer.
	if N.IsPacketTooBig(err) {
		return io.ErrShortWrite
	}
	return err
}

func (q *maxReplyDrain) copyTo(output N.PacketConn) (int64, error) {
	writer, counters := N.UnwrapCountPacketWriter(output, nil)
	stream := uot.MAXReplyVectors(q.ctx, writer)
	if stream == nil {
		return bufio.CopyPacket(output, q)
	}
	group := &maxReplyGroup{maxReplyDrain: q}
	defer group.close()
	return bufio.CopyPacketWithCounters(&maxReplyWriter{PacketWriter: writer, stream: stream}, group, q, nil, counters)
}

// This runs in the original download goroutine. Keep the existing copy,
// success counters, timeout wrapper and ordered stream or SS datagram writer.
// Neither packet connection is replaced for the upload or final close.
func copyMAXReplies(parent context.Context, input, output N.PacketConn) (int64, error) {
	ctx, cancel := context.WithCancel(parent)
	q := newMAXReplyDrain(ctx)
	if udp, owner := maxReplySocket(input); udp != nil && owner.replyGrant > 0 {
		grant := owner.replyGrant
		q.pressure = func() { growMAXSocketBurst(udp, grant) }
	}
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		// Cancellation must interrupt an in-progress stream write as well
		// as a blocked UDP read. A raw SS reply uses its flow signal above.
		// Neither deadline is applied to the shared listener socket.
		_ = input.SetReadDeadline(time.Now())
		_ = output.SetWriteDeadline(time.Now())
	})
	go q.receive(input)
	n, err := q.copyTo(output)
	if !stop() {
		<-interrupted
	}
	cancel()
	// Wake the blocked reader on write failure, or its space wait via
	// cancellation. Joining through channel close releases every leftover.
	_ = input.SetReadDeadline(time.Now())
	q.discard()
	if cause := context.Cause(parent); cause != nil {
		return n, cause
	}
	return n, err
}

type trackedPacketConn struct {
	replyGrant int // actual initial increase, recorded before either copy starts'''),
        ),
    },
}


def max_rx_overlay(source, owned, *, verify=False):
    # Preserve the pinned source checkout. Both the full dependency listing
    # and the compiler consume exactly the same generated, reversible overlay.
    replacements = {}
    for relative in MAX_RX['guards']:
        original = source / relative
        before = regular(original, 128 * 1024)
        after = POLICY.transform(MAX_RX, relative, before)
        backing = owned / relative
        if not verify:
            backing.parent.mkdir(parents=True, exist_ok=True)
            with backing.open('xb') as output:
                output.write(after)
        if (regular(backing, 128 * 1024) != after or
                POLICY.transform(MAX_RX, relative, after, True) != before):
            raise ValueError('MAX receive overlay failed a source check: ' + relative)
        replacements[str(original)] = str(backing)
    path = owned / 'overlay.json'
    payload = json.dumps({'Replace': replacements}, sort_keys=True).encode()
    if not verify:
        with path.open('xb') as output:
            output.write(payload)
    if regular(path, 64 * 1024) != payload:
        raise ValueError('MAX receive overlay map changed')
    return '-overlay=' + str(path)


def run(arguments, *, cwd=None, env=None, timeout=1200):
    result = subprocess.run(arguments, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('Server engine command failed: ' + ' '.join(arguments[:3]) + '\n' + result.stdout[-8000:] + result.stderr[-8000:])
    return result.stdout.strip()


def environment(target, *, compile=True):
    if target not in TARGETS:
        raise ValueError('Unsupported server sing-box target')
    system, arch = target.split('/')
    env = os.environ.copy()
    env.update(GOTOOLCHAIN=TOOLCHAIN if compile else 'local', GOWORK='off', GOFLAGS='',
               GOEXPERIMENT='', CGO_ENABLED='0', GOOS=system, GOARCH=arch,
               GOAMD64='v1', GOARM64='v8.0', GOMAXPROCS='2', GOSUMDB='sum.golang.org',
               GOPRIVATE='', GONOSUMDB='', GONOPROXY='', GOPROXY='https://proxy.golang.org,direct')
    env.pop('GOARM', None)
    return env


def regular(path, maximum):
    if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1 or not 0 < path.stat().st_size <= maximum:
        raise ValueError('Invalid owned server input: ' + str(path))
    return path.read_bytes()


def inputs():
    return [Path(__file__).resolve(), ROOT/'deploy/prepare-hysteria2-deadlines.py',
            ROOT/'mobile/hysteria2/quic_packet_transform.go.tmpl',
            ROOT/'mobile/hysteria2/salamander_packet_transform.go.tmpl',
            ROOT/'server/sing-box/install-release.sh']


def admit_installer():
    raw = regular(ROOT/'server/sing-box/install-release.sh', 16*1024)
    if hashlib.sha256(raw).hexdigest() != INSTALLER_SHA256:
        raise ValueError('Server installer differs from the pinned 1.14.7 library/archive release')


def digest():
    admit_installer()
    result = hashlib.sha256(b'routervpn-server-sing-box\0')
    for path in dict.fromkeys(inputs()):
        result.update(path.relative_to(ROOT).as_posix().encode() + b'\0' + path.read_bytes())
    return result.hexdigest()


def replacement_suffix():
    return ('\n' + ''.join('replace ' + item['module'] + ' ' + item['version'] + ' => ./' + item['copy'] + '\n' for item in MODULES)).encode()


def checkout(source):
    source = Path(source).resolve()
    if run(['git', '-C', str(source), 'rev-parse', 'HEAD']) != CORE:
        raise ValueError('Server sing-box requires exact revision ' + CORE)
    original = subprocess.check_output(['git', '-C', str(source), 'show', 'HEAD:go.mod'])
    if hashlib.sha256(original).hexdigest() != SOURCE_INPUTS['go.mod']:
        raise ValueError('Pinned server module identity changed')
    for name, expected in SOURCE_INPUTS.items():
        raw = regular(source/name, 512 * 1024)
        if name == 'go.mod' and raw == original + replacement_suffix():
            continue
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError('Pinned server source changed: ' + name)
    changed = run(['git', '-C', str(source), 'diff', '--name-only', 'HEAD']).splitlines()
    if set(changed) - {'go.mod'}:
        raise ValueError('Unrelated tracked server source edits')
    untracked = run(['git', '-C', str(source), 'ls-files', '--others', '--exclude-standard']).splitlines()
    prefixes = tuple(item['copy'] + '/' for item in MODULES)
    if any(not name.startswith(prefixes) for name in untracked):
        raise ValueError('Unrelated untracked server source files')
    return source, original


def prepare(source, env):
    source, original = checkout(source)
    POLICY.module_plan(source, env=env, modules=MODULES)
    for item in MODULES:
        target = source/item['copy']
        if target.exists() or target.is_symlink():
            POLICY.verify_tree(item, target)
            continue
        info = json.loads(run(['go', 'mod', 'download', '-json', item['module'] + '@' + item['version']], cwd=source, env=env))
        if info.get('Path') != item['module'] or info.get('Version') != item['version'] or info.get('Sum') != item['sum'] or info.get('Error'):
            raise ValueError('Pinned server dependency download differs')
        with tempfile.TemporaryDirectory(prefix='.routervpn-server-module-', dir=source) as temp:
            stage = Path(temp)/'module'
            stage.mkdir()
            POLICY.extract_verified(item, Path(info['Zip']), stage)
            stage.rename(target)
    # All module trees verify before a single byte of the module graph changes.
    for item in MODULES:
        POLICY.verify_tree(item, source/item['copy'])
    current = (source/'go.mod').read_bytes()
    expected = original + replacement_suffix()
    if current != expected:
        fd, name = tempfile.mkstemp(prefix='.routervpn-server-', suffix='.mod', dir=source)
        temp = Path(name)
        try:
            with os.fdopen(fd, 'wb') as output:
                output.write(expected)
            temp.chmod(stat.S_IMODE((source/'go.mod').stat().st_mode))
            if (source/'go.mod').read_bytes() != current:
                raise ValueError('Server module changed during preparation')
            os.replace(temp, source/'go.mod')
        finally:
            temp.unlink(missing_ok=True)
    verify_source(source, env)
    return source


def verify_source(source, env):
    source, _ = checkout(source)
    POLICY.verify(source, env=env, modules=MODULES)


def fetch_source(destination):
    destination.mkdir()
    run(['git', 'init', '--quiet', str(destination)])
    run(['git', '-C', str(destination), 'remote', 'add', 'origin', 'https://github.com/SagerNet/sing-box.git'])
    run(['git', '-C', str(destination), 'fetch', '--quiet', '--depth=1', 'origin', CORE])
    run(['git', '-C', str(destination), 'checkout', '--quiet', '--detach', 'FETCH_HEAD'])
    checkout(destination)


def check_binary(binary, target, env):
    raw = regular(binary, MAX_BINARY)
    if raw[:6] != b'\x7fELF\x02\x01':
        raise ValueError('Server engine is not a little-endian ELF64 binary')
    arch = target.split('/')[1]
    if int.from_bytes(raw[18:20], 'little') != {'amd64': 62, 'arm64': 183}[arch]:
        raise ValueError('Server engine machine type differs')
    metadata = run(['go', 'version', '-m', str(binary)], env=env)
    for expected in (TOOLCHAIN, 'GOOS=linux', 'GOARCH='+arch, 'CGO_ENABLED=0', '-tags='+TAGS, 'vcs.revision='+CORE):
        if expected not in metadata:
            raise ValueError('Server build metadata differs: ' + expected)
    for item in MODULES:
        if '\tdep\t'+item['module']+'\t'+item['version'] not in metadata or '\t=>\t./'+item['copy']+'\t' not in metadata:
            raise ValueError('Server engine lost its owned dependency copy')
    # Keep the compiler metadata portable when the verified bundle is staged or
    # its binary is copied beside the original libcronet.so in the final image.
    lines = metadata.splitlines()
    if not lines[0].endswith(': ' + TOOLCHAIN):
        raise ValueError('Server engine compiler header differs')
    lines[0] = 'sing-box: ' + TOOLCHAIN
    return raw, '\n'.join(lines)


def verify(destination, target, env=None, binary=None):
    admit_installer()
    destination = Path(destination).absolute()
    env = environment(target, compile=False) if env is None else env
    receipt = json.loads(regular(destination/'SING-BOX-RUNTIME.json', 64 * 1024))
    raw, metadata = check_binary(destination/'sing-box' if binary is None else Path(binary), target, env)
    expected = {'schema_version': 1, 'runtime': 'sing-box', 'upstream_version': VERSION, 'upstream_revision': CORE,
                'toolchain': TOOLCHAIN, 'target': target, 'cgo_enabled': False, 'build_tags': TAGS,
                'policy_sha256': digest(), 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw),
                'official_binary': False, 'requires_official_libcronet': True,
                'modules': [{'module': item['module'], 'version': item['version'], 'upstream_h1': item['sum'], 'copy': item['copy']} for item in MODULES]}
    if receipt != expected:
        raise ValueError('Server engine receipt differs from the exact build policy')
    if hashlib.sha256(regular(destination/'SING-BOX-LICENSE', 128*1024)).hexdigest() != SOURCE_INPUTS['LICENSE']:
        raise ValueError('Server engine source license differs')
    if regular(destination/'BUILDINFO.txt', 128*1024) != (metadata+'\n').encode():
        raise ValueError('Server engine build-info receipt differs')
    return receipt


def build(target, destination, source=None):
    env = environment(target)
    policy = digest()
    if run(['go', 'env', 'GOVERSION'], env=env) != TOOLCHAIN:
        raise ValueError('Server sing-box requires ' + TOOLCHAIN)
    destination = Path(destination).absolute()
    if destination.is_symlink():
        raise ValueError('Refusing a linked server output')
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() and any(destination.iterdir()):
        verify(destination, target, env)
        return destination
    with tempfile.TemporaryDirectory(prefix='.server-sing-box-build-', dir=destination.parent) as temp:
        temp = Path(temp)
        if source is None:
            source = temp/'source'
            fetch_source(source)
        source = prepare(source, env)
        overlay = max_rx_overlay(source, temp/'max-rx')
        print('Prepared exact full-feature sing-box server source', flush=True)
        # Resolve only this target's compiled closure; do not download Cronet
        # libraries for every other architecture or modify cached dependencies.
        run(['go', 'list', overlay, '-mod=readonly', '-tags='+TAGS, '-deps', './cmd/sing-box'], cwd=source, env=env)
        run(['go', 'mod', 'verify'], cwd=source, env=env)
        stage = temp/'bundle'
        stage.mkdir()
        ldflags = '-X github.com/sagernet/sing-box/constant.Version='+VERSION+' '+SHARED_LDFLAGS+' -s -w -buildid='
        print('Compiling exact full-feature sing-box server '+target, flush=True)
        run(['go', 'build', overlay, '-mod=readonly', '-p', '2', '-trimpath', '-buildvcs=true', '-tags='+TAGS,
             '-ldflags='+ldflags, '-o', str(stage/'sing-box'), './cmd/sing-box'], cwd=source, env=env)
        max_rx_overlay(source, temp/'max-rx', verify=True)
        verify_source(source, env)
        if digest() != policy:
            raise ValueError('Server build policy changed during compilation')
        raw, metadata = check_binary(stage/'sing-box', target, env)
        receipt = {'schema_version': 1, 'runtime': 'sing-box', 'upstream_version': VERSION, 'upstream_revision': CORE,
                   'toolchain': TOOLCHAIN, 'target': target, 'cgo_enabled': False, 'build_tags': TAGS,
                   'policy_sha256': policy, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw),
                   'official_binary': False, 'requires_official_libcronet': True,
                   'modules': [{'module': item['module'], 'version': item['version'], 'upstream_h1': item['sum'], 'copy': item['copy']} for item in MODULES]}
        (stage/'SING-BOX-RUNTIME.json').write_text(json.dumps(receipt, sort_keys=True, indent=2)+'\n')
        (stage/'SING-BOX-LICENSE').write_bytes((source/'LICENSE').read_bytes())
        (stage/'BUILDINFO.txt').write_text(metadata+'\n')
        (stage/'sing-box').chmod(0o755)
        verify(stage, target, env)
        if destination.exists():
            destination.rmdir()
        os.replace(stage, destination)
    print('Built verified patched sing-box '+target, flush=True)
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=TARGETS)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--binary', type=Path, help='installed binary to check against an existing receipt')
    args = parser.parse_args()
    if args.binary is not None and not args.verify:
        parser.error('--binary requires --verify')
    verify(args.destination, args.target, binary=args.binary) if args.verify else build(args.target, args.destination, args.source)
