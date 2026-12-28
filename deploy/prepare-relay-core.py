#!/usr/bin/env python3
"""Build the private relay CLI with exactly the mobile AWG transport implementation.

This prepares a disposable, exact-pinned source checkout; it never starts a VPN,
changes routes, or reads user profiles. All application-dependent files enter the
source digest and every import is relocated without substituting another engine.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CORE = '1ac1a339cb1223e9c70eae14c44411c75033c02d'
PACKAGES = ('awgpolicy', 'mobilemultihop', 'mobilepq', 'applexray', 'multihoprelay', 'routechoice', 'nativesip003', 'nativecomposite', 'mobileperf', 'hopmeasure', 'dnsmeasure', 'nativeopenvpn', 'mobilemtu', 'mtuprobe')
spec = importlib.util.spec_from_file_location('relay_amnezia', ROOT/'deploy/prepare-mobile-amnezia.py')
AMNEZIA = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AMNEZIA)

xray_spec = importlib.util.spec_from_file_location('relay_xray', ROOT/'deploy/prepare-apple-xray.py')
XRAY = importlib.util.module_from_spec(xray_spec)
xray_spec.loader.exec_module(XRAY)
whitening_spec = importlib.util.spec_from_file_location('relay_whitening', ROOT/'deploy/prepare-mobile-whitening.py')
WHITENING = importlib.util.module_from_spec(whitening_spec)
whitening_spec.loader.exec_module(WHITENING)
pq_spec = importlib.util.spec_from_file_location('relay_native_pq', ROOT/'deploy/prepare-server-pq.py')
PQ = importlib.util.module_from_spec(pq_spec)
pq_spec.loader.exec_module(PQ)
composite_spec = importlib.util.spec_from_file_location('relay_composite', ROOT/'deploy/prepare-mobile-composite.py')
COMPOSITE = importlib.util.module_from_spec(composite_spec)
composite_spec.loader.exec_module(COMPOSITE)
openvpn_spec = importlib.util.spec_from_file_location('relay_openvpn_close', ROOT/'deploy/mobile_openvpn_close_policy.py')
OPENVPN_CLOSE = importlib.util.module_from_spec(openvpn_spec)
openvpn_spec.loader.exec_module(OPENVPN_CLOSE)
strategy_spec = importlib.util.spec_from_file_location('relay_native_strategy', ROOT/'deploy/prepare-mobile-strategy.py')
STRATEGY = importlib.util.module_from_spec(strategy_spec)
strategy_spec.loader.exec_module(STRATEGY)
remote_spec = importlib.util.spec_from_file_location('relay_openvpn_remote', ROOT/'deploy/mobile_openvpn_remote_policy.py')
OPENVPN_REMOTE = importlib.util.module_from_spec(remote_spec)
remote_spec.loader.exec_module(OPENVPN_REMOTE)
_hy2_spec = importlib.util.spec_from_file_location('routervpn_native_hysteria2', ROOT/'deploy/native_hysteria2_flow_policy.py')
HY2 = importlib.util.module_from_spec(_hy2_spec)
_hy2_spec.loader.exec_module(HY2)
_tor_spec = importlib.util.spec_from_file_location('routervpn_server_tor', ROOT/'deploy/prepare-server-tor.py')
SERVER_TOR = importlib.util.module_from_spec(_tor_spec)
_tor_spec.loader.exec_module(SERVER_TOR)
_chain_spec = importlib.util.spec_from_file_location('routervpn_server_chain', ROOT/'deploy/prepare-server-node-chain.py')
SERVER_CHAIN = importlib.util.module_from_spec(_chain_spec)
_chain_spec.loader.exec_module(SERVER_CHAIN)
XRAY_VERSION = 'v1.260327.1-0.20260711155151-50231eaff98c'

_observation_spec = importlib.util.spec_from_file_location('routervpn_observation_policy', ROOT/'deploy/native_observation_policy.py')
OBSERVATION = importlib.util.module_from_spec(_observation_spec)
_observation_spec.loader.exec_module(OBSERVATION)
_naive_spec = importlib.util.spec_from_file_location('relay_naive_transport', ROOT/'deploy/native_naive_transport_policy.py')
NAIVE = importlib.util.module_from_spec(_naive_spec)
_naive_spec.loader.exec_module(NAIVE)

def inputs():
    files = [Path(__file__).resolve(), BURST_TEMPLATE, MASK_TEMPLATE, *sorted((ROOT / 'mobile/relay').glob('*.tmpl'))] + HY2.inputs() + AMNEZIA.inputs() + XRAY.sources() + WHITENING.inputs() + PQ.inputs() + COMPOSITE.inputs() + OPENVPN_CLOSE.inputs() + OPENVPN_REMOTE.inputs() + STRATEGY.inputs() + SERVER_TOR.inputs() + SERVER_CHAIN.inputs()
    for package in PACKAGES: files += sorted((ROOT/'internal'/package).glob('*.go'))
    return list(dict.fromkeys(files + OBSERVATION.inputs() + NAIVE.inputs()))

def digest():
    h = hashlib.sha256()
    for path in inputs(): h.update(str(path.relative_to(ROOT)).encode()+b'\0'+path.read_bytes())
    return h.hexdigest()

def prepare(vendor):
    vendor = vendor.resolve()
    if subprocess.check_output(['git','-C',str(vendor),'rev-parse','HEAD'],text=True).strip()!=CORE:
        raise ValueError('Private AWG relay requires the exact native core')
    if not (vendor/'go.mod').read_text().startswith('module github.com/sagernet/sing-box\n'):
        raise ValueError('Not a disposable native sing-box checkout')
    NAIVE.prepare(vendor)
    OBSERVATION.prepare(vendor)
    for package in PACKAGES:
        output = vendor/'experimental/libbox/routervpn'/package
        if not output.resolve().is_relative_to(vendor): raise ValueError('Relay package target escaped the pinned checkout')
        output.mkdir(parents=True,exist_ok=True)
        if package == 'applexray':
            parent_test = output/'preparation_test.go'
            if parent_test.is_symlink(): raise ValueError('Linked parent-only test in native policy tree')
            if parent_test.exists():
                raise ValueError('Old test projection: recreate disposable native checkout')
        for path in (ROOT/'internal'/package).glob('*.go'):
            if path.name.endswith('_test.go'): continue
            # Native provenance compares the exact source bytes after import
            # relocation. Text-mode writes translate LF to CRLF on Windows
            # and make the copied compiler differ from its captured source.
            content = OBSERVATION.rewrite(path.read_bytes())
            for name in PACKAGES:
                content = content.replace(('"router-vpn/internal/'+name+'"').encode(),
                    ('"github.com/sagernet/sing-box/experimental/libbox/routervpn/'+name+'"').encode())
            target=output/path.name
            if target.is_symlink(): raise ValueError('Refusing a linked relay source destination')
            target.write_bytes(content)
    AMNEZIA.prepare(vendor)
    # The ordinary AWG bundle also compiles the remote transport wrapper.
    # Its original-close owner must exist before that shared client patch;
    # prepare_native performs its later full-composition verification too.
    OPENVPN_CLOSE.prepare(vendor)
    OPENVPN_REMOTE.prepare(vendor)
    for source in (ROOT/'mobile/relay').glob('*.tmpl'):
        target = vendor/'cmd/sing-box'/('routervpn_relay_'+source.name.removesuffix('.tmpl'))
        if target.is_symlink(): raise ValueError('Linked native relay command destination')
        target.write_bytes(source.read_bytes())
    print('Private relay source digest:', digest())

# The client receives QUIC DATAGRAM frames in one loop. Dispatching each frame
# as a separate task can reorder a single flow or let shutdown overtake it.
# Keep the existing nonblocking per-flow queues and fragment reassembly.
HY2_PACKETS = 'hysteria2/client_packet.go'
DESKTOP_HY2 = HY2.OWNER.previous_module_copy(HY2.HY2)
DESKTOP_HY2['guards'][HY2_PACKETS] = '4c8602524d8d34a62e9664e62d62c12fcd497062'
DESKTOP_HY2['patches'][HY2_PACKETS] = (
    ('''\t\tgo func() {
\t\t\thErr := c.handleMessage(conn, message)
\t\t\tif hErr != nil {
\t\t\t\tconn.closeWithError(E.Cause(hErr, "handle message"))
\t\t\t}
\t\t}()
''', '''\t\tif err := c.handleMessage(conn, message); err != nil {
\t\t\tconn.closeWithError(E.Cause(err, "handle message"))
\t\t\treturn
\t\t}
'''),
)


def prepare_ordered_hy2(vendor):
    module = vendor / DESKTOP_HY2['copy']
    # Upgrade only the complete verified shared projection. On subsequent
    # calls verify the desktop projection directly, without undoing it.
    if not module.exists() or HY2.OWNER.git_blob(HY2.owned(module, HY2_PACKETS).read_bytes()) == DESKTOP_HY2['guards'][HY2_PACKETS]:
        HY2.prepare(vendor)
        path = HY2.owned(module, HY2_PACKETS)
        path.write_bytes(HY2.OWNER.transform(DESKTOP_HY2, HY2_PACKETS, path.read_bytes()))
    _, _, _, template, prepared, upgrading = HY2.plan(vendor)
    if prepared or upgrading:
        HY2.upgrade_stream_modules(vendor, DESKTOP_HY2, template)
    if not prepared and not HY2.upgrade_pair(vendor, DESKTOP_HY2):
        raise ValueError('Native Hysteria2 routing is missing')
    HY2.OWNER.verify(vendor, modules=(HY2.OWNER.QUIC, DESKTOP_HY2))


# Enable bounded headroom for authenticated desktop Hysteria2 datagrams.
# Other QUIC users and the server keep the original limits. No waiting or
# mixing of sessions is allowed on the connection's frame dispatch loop.
BURST_TEMPLATE = ROOT/'mobile/desktop/hysteria2_receive.go.tmpl'
BURST_QUIC = HY2.OWNER.previous_module_copy(HY2.OWNER.QUIC)
BURST_QUIC['patches']['datagram_queue.go'] = (
    ('\trcvMx    sync.Mutex\n', '\tclientBurst bool // guarded by rcvMx\n\trcvMx    sync.Mutex\n'),
    ('// HandleDatagramFrame handles a received DATAGRAM frame.', '''// RouterVPNEnableDatagramBurst reserves no memory up front. Only normal
// MTU-sized replies can use the additional space (at most 256 KiB).
func (c *Conn) RouterVPNEnableDatagramBurst() {
	if q := c.datagramQueue; q != nil {
		q.rcvMx.Lock()
		q.clientBurst = true
		q.rcvMx.Unlock()
	}
}

// HandleDatagramFrame handles a received DATAGRAM frame.'''),
    ('if len(h.rcvQueue) < maxDatagramRcvQueueLen {',
     'if len(h.rcvQueue) < maxDatagramRcvQueueLen || (h.clientBurst && len(data) <= 2048 && len(h.rcvQueue) < 2*maxDatagramRcvQueueLen) {'),
    ('\t\t\th.rcvQueue = h.rcvQueue[1:]', '\t\t\th.rcvQueue[0] = nil\n\t\t\th.rcvQueue = h.rcvQueue[1:]'),
)
PRE_PACING_HY2 = HY2.OWNER.previous_module_copy(DESKTOP_HY2)
PRE_RECOVERY_BURST_QUIC = HY2.OWNER.previous_module_copy(HY2.BEFORE_RECOVERY)
PRE_RECOVERY_BURST_QUIC['patches']['datagram_queue.go'] = BURST_QUIC['patches']['datagram_queue.go']
PRE_STARVATION_BURST_QUIC = HY2.OWNER.previous_module_copy(HY2.BEFORE_STARVATION)
PRE_STARVATION_BURST_QUIC['patches']['datagram_queue.go'] = BURST_QUIC['patches']['datagram_queue.go']
PRE_LEAD_BURST_QUIC = HY2.OWNER.previous_module_copy(HY2.BEFORE_LEAD)
PRE_LEAD_BURST_QUIC['patches']['datagram_queue.go'] = BURST_QUIC['patches']['datagram_queue.go']
PRE_REFILL_BURST_QUIC = HY2.OWNER.previous_module_copy(HY2.BEFORE_REFILL)
PRE_REFILL_BURST_QUIC['patches']['datagram_queue.go'] = BURST_QUIC['patches']['datagram_queue.go']
PRIOR_BURST_QUIC = HY2.OWNER.previous_module_copy(HY2.DRAIN_CREDIT)
PRIOR_BURST_QUIC['patches']['datagram_queue.go'] = BURST_QUIC['patches']['datagram_queue.go']
PRE_PACING_HY2['patches'][HY2_PACKETS] += (
    ('import E "github.com/sagernet/sing/common/exceptions"', '''import (
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)'''),
    ('func (c *Client) loopMessages(conn *clientQUICConnection) {',
     '''func (c *Client) loopMessages(conn *clientQUICConnection) {
	var delivery routerVPNClientDelivery
	defer delivery.close()
	conn.quicConn.RouterVPNEnableDatagramBurst()'''),
    ('c.handleMessage(conn, message)', 'c.handleMessage(conn, message, &delivery)'),
    ('handleMessage(conn *clientQUICConnection, data []byte)',
     'handleMessage(conn *clientQUICConnection, data []byte, delivery *routerVPNClientDelivery)'),
    ('conn.handleUDPMessage(message)', 'conn.handleUDPMessage(message, delivery)'),
    ('handleUDPMessage(message *udpMessage)', 'handleUDPMessage(message *udpMessage, delivery *routerVPNClientDelivery)'),
    ('\tudpConn.inputPacket(message)\n}\n',
     '\tdelivery.input(udpConn, message)\n}\n\n' + BURST_TEMPLATE.read_text(encoding='utf-8')),
)


# A protected connection reads one packet, even with the eight-byte
# Salamander header. The general-purpose reader otherwise borrows a 20 KiB
# GSO buffer for every 1460-byte receive. Do not change send capacities,
# the datagram limit, the server, or the kernel offload reader.
DISPATCH_QUIC = BURST_QUIC
POOL_QUIC = HY2.OWNER.previous_module_copy(DISPATCH_QUIC)
POOL_QUIC['guards']['buffer_pool.go'] = 'e9dd78b6a29eef0e4c83727e02f39de3c37b74b5'
POOL_QUIC['patches']['buffer_pool.go'] = (
    ('func (b *packetBuffer) putBack() {', """const maskedPacketSize = protocol.MaxPacketBufferSize + 8

var maskedPacketPool = sync.Pool{New: func() any {
	return &packetBuffer{Data: make([]byte, maskedPacketSize)}
}}

func connectedReadBuffer(size int) *packetBuffer {
	if size != maskedPacketSize {
		return readPacketBuffer(size)
	}
	b := maskedPacketPool.Get().(*packetBuffer)
	b.refCount = 1
	b.Data = b.Data[:size]
	return b
}

func (b *packetBuffer) putBack() {
	if cap(b.Data) == maskedPacketSize {
		maskedPacketPool.Put(b)
		return
	}"""),
)
BURST_QUIC = HY2.OWNER.previous_module_copy(POOL_QUIC)
_CONNECTED = 'func (c *basicConnectedConn) ReadPacket() (receivedPacket, error) {\n\tbuffer := '
BURST_QUIC['patches']['sys_conn.go'] += (
    (_CONNECTED+'readPacketBuffer(c.packetReadSize)', _CONNECTED+'connectedReadBuffer(c.packetReadSize)'),
)


_BEFORE_RECOVERY = HY2.OWNER.previous_module_copy(BURST_QUIC)
_BEFORE_RECOVERY['patches']['flow_controller_base.go'] = HY2.BEFORE_RECOVERY['patches']['flow_controller_base.go']


# The pre-port sing-quic sender ignored ACK-only packets for pacing.
# Retain the exact application module, packet accounting and BBR profiles.
# Only the pacing debit changes. The pinned .16 server already does this.
_BBR_SENDER = 'congestion_meta2/bbr_sender.go'
_PRE_MASK_HY2 = HY2.OWNER.previous_module_copy(PRE_PACING_HY2)
_PRE_MASK_HY2['guards'][_BBR_SENDER] = 'f5c7d83ca3d0867be0832e2312e86260a4a31269'
_PRE_MASK_HY2['patches'][_BBR_SENDER] = (
    ('\tb.pacer.SentPacket(sentTime, bytes)\n',
     '\tif isRetransmittable {\n\t\tb.pacer.SentPacket(sentTime, bytes)\n\t}\n'),
)


# Restore the saved desktop transport's QUIC send scheduling from
# github.com/sagernet/quic-go v0.61.0-sing-box-mod.16. Keep our existing
# packet transforms, stream credit and cancellation on the pinned module.
_PRE_SEND_QUIC = BURST_QUIC
_SEND_SCHEDULING = {
    'framer.go': ('ff10a5d9916d50e3931efaae33bd2495ec361666', (
        ('''	activeStreams            map[protocol.StreamID]streamFrameGetter
	streamQueue              ringbuffer.RingBuffer[protocol.StreamID]
''',
         '''	activeStreams            map[protocol.StreamID]streamFrameGetter
	blockedStreams           map[protocol.StreamID]struct{}
	streamQueue              ringbuffer.RingBuffer[protocol.StreamID]
'''),
        ('''		activeStreams:            make(map[protocol.StreamID]streamFrameGetter),
		streamsWithControlFrames: make(map[protocol.StreamID]streamControlFrameGetter),
''',
         '''		activeStreams:            make(map[protocol.StreamID]streamFrameGetter),
		blockedStreams:           make(map[protocol.StreamID]struct{}),
		streamsWithControlFrames: make(map[protocol.StreamID]streamControlFrameGetter),
'''),
        ('''	}
}
''',
         '''	}
}

func (f *framer) HasUnblockedStreamData() bool {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return len(f.activeStreams) > len(f.blockedStreams)
}
'''),
        ('''	f.mutex.Lock()
	if _, ok := f.activeStreams[id]; !ok {
''',
         '''	f.mutex.Lock()
	delete(f.blockedStreams, id)
	if _, ok := f.activeStreams[id]; !ok {
'''),
        ('''	delete(f.activeStreams, id)
	// We don't delete the stream from the streamQueue,
''',
         '''	delete(f.activeStreams, id)
	delete(f.blockedStreams, id)
	// We don't delete the stream from the streamQueue,
'''),
        ('''		f.streamQueue.PushBack(id)
	} else { // no more data to send. Stream is not active
		delete(f.activeStreams, id)
	}
''',
         '''		f.streamQueue.PushBack(id)
		if frame.Frame == nil {
			f.blockedStreams[id] = struct{}{}
		} else {
			delete(f.blockedStreams, id)
		}
	} else { // no more data to send. Stream is not active
		delete(f.activeStreams, id)
		delete(f.blockedStreams, id)
	}
'''),
        ('''	}
	clear(f.streamsWithControlFrames)
''',
         '''	}
	clear(f.blockedStreams)
	clear(f.streamsWithControlFrames)
'''),
    )),
    'internal/congestion/cubic_sender.go': ('39057b613302bd8edc3d9aed300bf7032239998d', (
        (''') {
	c.pacer.SentPacket(sentTime, bytes)
	if !isRetransmittable {
''',
         ''') {
	if !isRetransmittable {
'''),
        ('''	}
	c.largestSentPacketNumber = packetNumber
''',
         '''	}
	c.pacer.SentPacket(sentTime, bytes)
	c.largestSentPacketNumber = packetNumber
'''),
    )),
    'internal/ackhandler/interfaces.go': ('118af3d968e2c52162acfcf8cf6a6499e67a866c', (
        ('''
	// MaybeNotifyAppLimited records that the packer has no data to send. The congestion
	// controller is notified on the next sent packet.
	MaybeNotifyAppLimited()
}
''',
         '''
	// UpdateAppLimited is called after every attempt to send packets. The congestion
	// controller is notified on the packets sent while the connection is application-limited.
	UpdateAppLimited(now monotime.Time, hasPendingData bool)
}
'''),
    )),
    'internal/ackhandler/sent_packet_handler.go': ('852ed7629017c3ebacacb8f89f8a8dc42cc0c79d', (
        ('''	nextCongestionPacketNumber atomic.Int64
	packerEmptyTime            monotime.Time

''',
         '''	nextCongestionPacketNumber atomic.Int64
	appLimitedSince            monotime.Time

'''),
        ('''	if cc.injected {
		if !h.packerEmptyTime.IsZero() {
			if cc.extended != nil && t.Sub(h.packerEmptyTime) >= appLimitedThreshold && cc.CanSend(priorInFlight) {
				cc.extended.OnAppLimited(priorInFlight)
			}
			h.packerEmptyTime = 0
		}
''',
         '''	if cc.injected {
		if cc.extended != nil && !h.appLimitedSince.IsZero() && t.Sub(h.appLimitedSince) >= appLimitedThreshold && cc.CanSend(priorInFlight) {
			cc.extended.OnAppLimited(priorInFlight)
		}
'''),
        ('''
// Chromium reports application-limited from QuicConnection::CheckIfApplicationLimited while
// its stream send buffers still hold everything the application queued, so an empty packet
// creator there means the application is out of data. SendStream.Write hands the packer one
// call's worth of data at a time, so the packer also runs empty between the Write calls of a
// sender that keeps up with the pacer. The report is made on the next packet sent, when the
// packer has stayed empty for longer than the burst the pacer allows.
func (h *sentPacketHandler) MaybeNotifyAppLimited() {
	if h.packerEmptyTime.IsZero() {
		h.packerEmptyTime = monotime.Now()
	}
''',
         '''
// Chromium runs QuicConnection::CheckIfApplicationLimited after every flush, including the
// flushes that only carry acknowledgements and control frames, and reports application-limited
// when no packet is buffered in the writer and no stream is willing to write. Streams blocked by
// flow control are not willing to write, and the stream send buffers there hold everything the
// application queued. SendStream.Write hands the framer one call's worth of data at a time, so
// a sender that keeps up with the pacer also runs out of stream data between its Write calls;
// the report is therefore only made once the connection has stayed application-limited for
// longer than the burst the pacer allows.
func (h *sentPacketHandler) UpdateAppLimited(now monotime.Time, hasPendingData bool) {
	if hasPendingData || h.SendMode(now) != SendAny {
		h.appLimitedSince = 0
	} else if h.appLimitedSince.IsZero() {
		h.appLimitedSince = now
	}
'''),
    )),
    'connection.go': ('3df2ac2a8c64a9504c5843b49e3138318e734894', (
        ('''			break runLoop
		}
		if c.sendQueue.WouldBlock() {
''',
         '''			break runLoop
		}
		c.sentPacketHandler.UpdateAppLimited(now, c.sendQueue.WouldBlock() || c.framer.HasUnblockedStreamData() || c.datagramQueue.Peek() != nil)
		if c.sendQueue.WouldBlock() {
'''),
        ('''			if err == errNothingToPack {
				buf.Release()
				c.sentPacketHandler.MaybeNotifyAppLimited()
				return nil
''',
         '''			if err == errNothingToPack {
				buf.Release()
				return nil
'''),
        ('''			}
			c.sentPacketHandler.MaybeNotifyAppLimited()
			if buf.Len() == 0 {
''',
         '''			}
			if buf.Len() == 0 {
'''),
    )),
}


def _desktop_sender(spec, relative):
    result = HY2.OWNER.previous_module_copy(spec)
    guard, edits = _SEND_SCHEDULING[relative]
    if result['guards'].get(relative, guard) != guard:
        raise ValueError('QUIC sender source guard changed')
    result['guards'][relative] = guard
    result['patches'][relative] = result['patches'].get(relative, ()) + edits
    return result


for _sender_file in _SEND_SCHEDULING:
    BURST_QUIC = _desktop_sender(BURST_QUIC, _sender_file)


# The standalone connected transport can submit complete encoded UDP
# groups. A protected desktop connection deliberately has no raw FD.
# Retain the same wire grouping only when its owner supplies that operation.
_PRE_SOCKET_QUIC = BURST_QUIC
BURST_QUIC = HY2.OWNER.previous_module_copy(_PRE_SOCKET_QUIC)
BURST_QUIC['patches']['sys_conn.go'] += (
    ('''		return &basicConnectedConn{Conn: c, remoteAddr: c.RemoteAddr(), supportsDF: true}, nil
''', '''		basic := &basicConnectedConn{Conn: c, remoteAddr: c.RemoteAddr(), supportsDF: true}
		if owner, ok := c.(interface {
			RouterVPNQUICSegments(net.Conn) func([]byte, uint16) (int, error)
		}); ok {
			basic.writeSegments = owner.RouterVPNQUICSegments(c)
		}
		return basic, nil
'''),
    ('''type basicConnectedConn struct {
	net.Conn
''', '''type basicConnectedConn struct {
	net.Conn
	writeSegments func([]byte, uint16) (int, error)
'''),
    ('''	if gsoSize != 0 {
		panic("cannot use GSO with a basicConnectedConn")
	}
	if ecn != protocol.ECNUnsupported {
		panic("cannot use ECN with a basicConnectedConn")
	}
	return c.Write(b)
''', '''	if ecn != protocol.ECNUnsupported {
		panic("cannot use ECN with a basicConnectedConn")
	}
	if gsoSize != 0 {
		if c.writeSegments == nil {
			panic("cannot use GSO with a basicConnectedConn")
		}
		return c.writeSegments(b, gsoSize)
	}
	return c.Write(b)
'''),
    ('''func (c *basicConnectedConn) capabilities() connCapabilities {
	return connCapabilities{DF: c.supportsDF}
}''','''func (c *basicConnectedConn) capabilities() connCapabilities {
	return connCapabilities{DF: c.supportsDF, GSO: c.writeSegments != nil}
}'''),
)


# A protected connection has no OOB descriptor. Keep a kernel receive
# group together only when its owner explicitly admits the exact peer.
_PRE_LISTENER_QUIC = BURST_QUIC
BURST_QUIC = HY2.OWNER.previous_module_copy(_PRE_LISTENER_QUIC)
BURST_QUIC['guards']['transport.go'] = 'f335ca1945ccebf0248ba36d9292377098d3813a'
BURST_QUIC['patches']['transport.go'] = (
    ('	"github.com/sagernet/quic-go/internal/protocol"',
     '''	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"'''),
    ('''func (t *Transport) listen(conn rawConn) {
	for {''', '''// The listener alone owns these immediately available packets. A batch
// never survives listener exit and does not replace the transport socket.
type routerVPNReceiveGroup struct {
	*basicConnectedConn
	read      func([][]byte, []int) (int, error)
	current   func() error
	buffers   [8]*packetBuffer
	wire      [8][]byte
	sizes     [8]int
	next, end int
}

func routerVPNListenReader(conn rawConn) (rawConn, *routerVPNReceiveGroup) {
	upstream := conn
	transform, masked := conn.(*packetTransformConn)
	if masked {
		upstream = transform.rawConn
	}
	basic, ok := upstream.(*basicConnectedConn)
	if !ok {
		return conn, nil
	}
	owner, ok := basic.Conn.(interface {
		RouterVPNQUICReadBatch(net.Conn) (func([][]byte, []int) (int, error), func() error)
	})
	if !ok {
		return conn, nil
	}
	read, current := owner.RouterVPNQUICReadBatch(basic.Conn)
	if read == nil || current == nil {
		return conn, nil
	}
	group := &routerVPNReceiveGroup{basicConnectedConn: basic, read: read, current: current}
	if masked {
		// Keep the original decoder, per-datagram accounting, short-packet
		// rejection and wire size. The writer keeps using the original socket.
		replica := *transform
		replica.rawConn = group
		return &replica, group
	}
	return group, group
}

func (r *routerVPNReceiveGroup) release() {
	for i, b := range r.buffers {
		if b != nil {
			clear(b.Data)
			b.Release()
			r.buffers[i] = nil
			r.wire[i] = nil
		}
	}
}

func (r *routerVPNReceiveGroup) ReadPacket() (receivedPacket, error) {
	if r.next == r.end {
		for i, b := range r.buffers {
			if b == nil {
				b = connectedReadBuffer(r.packetReadSize)
				r.buffers[i], r.wire[i] = b, b.Data
			}
		}
		clear(r.sizes[:])
		n, err := r.read(r.wire[:], r.sizes[:])
		if err != nil {
			return receivedPacket{}, err
		}
		if n <= 0 || n > len(r.wire) {
			return receivedPacket{}, net.ErrClosed
		}
		for i, size := range r.sizes[:n] {
			if size < 0 || size > len(r.buffers[i].Data) {
				return receivedPacket{}, net.ErrClosed
			}
		}
		r.next, r.end = 0, n
	}
	// A read deadline can expire, or a grant can be revoked, while the
	// transport processes an earlier packet. Never release a stale suffix.
	if err := r.current(); err != nil {
		return receivedPacket{}, err
	}
	i := r.next
	r.next++
	b := r.buffers[i]
	r.buffers[i], r.wire[i] = nil, nil
	return receivedPacket{remoteAddr: r.remoteAddr, rcvTime: monotime.Now(), data: b.Data[:r.sizes[i]], buffer: b}, nil
}

func (t *Transport) listen(conn rawConn) {
	conn, batch := routerVPNListenReader(conn)
	if batch != nil {
		defer batch.release()
	}
	for {'''),
)


# The server, Android and Apple mobile builds still use the shared upstream
# adapter. This projection replaces storage and call granularity only.
MASK_TEMPLATE = ROOT/'mobile/desktop/hysteria2_mask.go.tmpl'
_MASK_FILE = 'hysteria2/routervpn_salamander_transform.go'


def desktop_mask():
    original = HY2.OWNER.template(_PRE_MASK_HY2['extra'][_MASK_FILE])
    if hashlib.sha256(original).hexdigest() != 'a10edf78fbef22136d13a9273207dbc70af6d3b34a6cb13533aec95866c9abed':
        raise ValueError('Unexpected desktop packet transform')
    data = original.decode()
    for before, after in (
            ('"crypto/rand"', '"crypto/rand"\n\t"crypto/subtle"'),
            ('func salamanderEncodePacket(', MASK_TEMPLATE.read_text(encoding='utf-8') + '\nfunc salamanderEncodePacket('),
            ('blake2b.Sum256(append(password, dst[:salamanderSaltLen]...))', 'salamanderDigest(password, dst[:salamanderSaltLen])'),
            ('blake2b.Sum256(append(password, packet[:salamanderSaltLen]...))', 'salamanderDigest(password, packet[:salamanderSaltLen])'),
            ('salamanderXOR(dst[salamanderSaltLen:], src, &key, 0)', 'salamanderMaskBlock(dst[salamanderSaltLen:], src, &key)'),
            ('salamanderXOR(data, data, &key, 0)', 'salamanderMaskBlock(data, data, &key)')):
        if data.count(before) != 1:
            raise ValueError('Desktop mask lost its exact upstream boundary')
        data = data.replace(before, after)
    return data.encode()


BURST_HY2 = HY2.OWNER.previous_module_copy(_PRE_MASK_HY2)
BURST_HY2['extra'][_MASK_FILE] = desktop_mask()


# Previous verified desktop listeners used the issue width as the total
# number of slots. Keep their exact source so a prepared tree can be upgraded
# or restored without touching the shared server / mobile modules.
_NARROW_QUIC = BURST_QUIC
BURST_QUIC = HY2.OWNER.previous_module_copy(_NARROW_QUIC)


def desktop_receive_slots():
    key, listener = _NARROW_QUIC['patches']['transport.go'][-1]
    for old, new in (
            ('buffers   [8]*packetBuffer', 'capacity  int\n\tbuffers   [24]*packetBuffer'),
            ('wire      [8][]byte', 'wire      [24][]byte'),
            ('sizes     [8]int', 'sizes     [24]int'),
            ('group := &routerVPNReceiveGroup{basicConnectedConn: basic, read: read, current: current}', '''group := &routerVPNReceiveGroup{basicConnectedConn: basic, read: read, current: current, capacity: 8}
	// Only an explicitly admitted Linux socket may finish the rest of an
	// envelope it already received. No change to the read budget or GSO.
	if extended, ok := basic.Conn.(interface{ RouterVPNQUICReadSlots(net.Conn) int }); ok &&
		extended.RouterVPNQUICReadSlots(basic.Conn) == len(group.buffers) {
		group.capacity = len(group.buffers)
	}'''),
            ('for i, b := range r.buffers {', 'for i, b := range r.buffers[:r.capacity] {'),
            ('clear(r.sizes[:])', 'clear(r.sizes[:r.capacity])'),
            ('r.read(r.wire[:], r.sizes[:])', 'r.read(r.wire[:r.capacity:r.capacity], r.sizes[:r.capacity:r.capacity])'),
            ('n > len(r.wire)', 'n > r.capacity')):
        if listener.count(old) != (2 if old.startswith('for i, b') else 1):
            raise ValueError('Desktop QUIC reader changed before grouping')
        listener = listener.replace(old, new)
    return _NARROW_QUIC['patches']['transport.go'][:-1] + ((key, listener),)


BURST_QUIC['patches']['transport.go'] = desktop_receive_slots()


# An unmodified connected QUIC transport sets DF on its own descriptor.
# The protected physical owner can report the same capability after it has
# configured and read back the exact socket. Retain existing behavior for
# other wrappers that have their own packet-size policy.
_PRE_PATH_MTU_QUIC = BURST_QUIC
BURST_QUIC = HY2.OWNER.previous_module_copy(_PRE_PATH_MTU_QUIC)
BURST_QUIC['patches']['sys_conn.go'] += (
    ('''			basic.writeSegments = owner.RouterVPNQUICSegments(c)
		}
		return basic, nil''', '''			basic.writeSegments = owner.RouterVPNQUICSegments(c)
		}
		if owner, ok := c.(interface {
			RouterVPNQUICPathMTU(net.Conn) (bool, bool)
		}); ok {
			if supported, owned := owner.RouterVPNQUICPathMTU(c); owned {
				basic.supportsDF = supported
			}
		}
		return basic, nil'''),
)


def prepare_desktop_hy2(vendor):
    vendor = Path(vendor).resolve()
    owner = HY2.OWNER
    directory = vendor / BURST_QUIC['copy']
    name = 'sys_conn.go'
    if directory.exists() and b'RouterVPNQUICPathMTU' in HY2.owned(directory, name).read_bytes():
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop QUIC socket has no verified routing')
        owner.verify(vendor, modules=(BURST_QUIC, BURST_HY2))
        return
    _prepare_before_path_mtu(vendor)
    path = HY2.owned(directory, name)
    original = path.read_bytes()
    upstream = owner.transform(_PRE_PATH_MTU_QUIC, name, original, reverse=True)
    expected = owner.transform(BURST_QUIC, name, upstream)
    try:
        owner.upgrade_prepared_file(BURST_QUIC, _PRE_PATH_MTU_QUIC, directory, name)
        owner.verify(vendor, modules=(BURST_QUIC, BURST_HY2))
    except BaseException:
        if not path.is_symlink() and path.read_bytes() == expected:
            path.write_bytes(original)
        raise


def _prepare_before_path_mtu(vendor):
    vendor = Path(vendor).resolve()
    owner = HY2.OWNER
    directory = vendor / _PRE_PATH_MTU_QUIC['copy']
    name = 'transport.go'
    if directory.exists() and b'RouterVPNQUICReadSlots' in HY2.owned(directory, name).read_bytes():
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop QUIC reader has no verified routing')
        owner.verify(vendor, modules=(_PRE_PATH_MTU_QUIC, BURST_HY2))
        return
    _prepare_before_slots(vendor)
    path = HY2.owned(directory, name)
    original = path.read_bytes()
    upstream = owner.transform(_NARROW_QUIC, name, original, reverse=True)
    expected = owner.transform(_PRE_PATH_MTU_QUIC, name, upstream)
    try:
        owner.upgrade_prepared_file(_PRE_PATH_MTU_QUIC, _NARROW_QUIC, directory, name)
        owner.verify(vendor, modules=(_PRE_PATH_MTU_QUIC, BURST_HY2))
    except BaseException:
        if not path.is_symlink() and path.read_bytes() == expected:
            path.write_bytes(original)
        raise


def _prepare_before_slots(vendor):
    vendor = Path(vendor).resolve()
    owner = HY2.OWNER
    directory = vendor / BURST_HY2['copy']
    expected = BURST_HY2['extra'][_MASK_FILE]
    if directory.exists() and HY2.owned(directory, _MASK_FILE).read_bytes() == expected:
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop packet transform has no verified routing')
        owner.verify(vendor, modules=(_NARROW_QUIC, BURST_HY2))
        return
    _prepare_before_mask(vendor)
    path = HY2.owned(directory, _MASK_FILE)
    original = owner.template(_PRE_MASK_HY2['extra'][_MASK_FILE])
    if path.read_bytes() != original:
        raise ValueError('Desktop packet helper changed before installation')
    try:
        path.write_bytes(expected)
        owner.verify(vendor, modules=(_NARROW_QUIC, BURST_HY2))
    except BaseException:
        if not path.is_symlink() and path.read_bytes() == expected:
            path.write_bytes(original)
        raise


def _prepare_before_mask(vendor):
    vendor = Path(vendor).resolve()
    owner = HY2.OWNER
    directory = vendor / _NARROW_QUIC['copy']
    name = 'transport.go'
    if directory.exists() and b'routerVPNListenReader' in HY2.owned(directory, name).read_bytes():
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop QUIC listener has no verified routing')
        owner.verify(vendor, modules=(_NARROW_QUIC, _PRE_MASK_HY2))
        return

    _prepare_before_group(vendor)
    path = HY2.owned(directory, name)
    original = path.read_bytes()
    pristine = owner.transform(_PRE_LISTENER_QUIC, name, original, reverse=True)
    expected = owner.transform(_NARROW_QUIC, name, pristine)
    try:
        owner.upgrade_prepared_file(_NARROW_QUIC, _PRE_LISTENER_QUIC, directory, name)
        owner.verify(vendor, modules=(_NARROW_QUIC, _PRE_MASK_HY2))
    except BaseException:
        if not path.is_symlink() and path.read_bytes() == expected:
            path.write_bytes(original)
        raise


def _prepare_before_group(vendor):
    vendor = Path(vendor).resolve()
    owner = HY2.OWNER
    directory = vendor / _PRE_LISTENER_QUIC['copy']
    name = 'sys_conn.go'
    if directory.exists() and b'RouterVPNQUICSegments' in HY2.owned(directory, name).read_bytes():
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop Hysteria2 routing is missing')
        owner.verify(vendor, modules=(_PRE_LISTENER_QUIC, _PRE_MASK_HY2))
        return

    _prepare_before_socket(vendor)
    path = HY2.owned(directory, name)
    original = path.read_bytes()
    pristine = owner.transform(_PRE_SOCKET_QUIC, name, original, reverse=True)
    expected = owner.transform(_PRE_LISTENER_QUIC, name, pristine)
    try:
        owner.upgrade_prepared_file(_PRE_LISTENER_QUIC, _PRE_SOCKET_QUIC, directory, name)
        owner.verify(vendor, modules=(_PRE_LISTENER_QUIC, _PRE_MASK_HY2))
    except BaseException:
        if not path.is_symlink() and path.read_bytes() == expected:
            path.write_bytes(original)
        raise


def _prepare_before_socket(vendor):
    vendor = Path(vendor).resolve()
    directory = vendor / _PRE_SOCKET_QUIC['copy']
    owner = HY2.OWNER
    if directory.exists():
        marker = HY2.owned(directory, 'framer.go')
        if owner.git_blob(marker.read_bytes()) != _PRE_SOCKET_QUIC['guards']['framer.go']:
            if not HY2.plan(vendor)[4]:
                raise ValueError('Desktop Hysteria2 routing is missing')
            owner.verify(vendor, modules=(_PRE_SOCKET_QUIC, _PRE_MASK_HY2))
            return

    _prepare_before_sender(vendor)
    # The previous verifier checked every file in both modules. Only
    # advance from complete verified states and unwind our own edits if
    # a later file cannot be adopted.
    prior = _PRE_SEND_QUIC
    changes = []
    try:
        for name in _SEND_SCHEDULING:
            following = _desktop_sender(prior, name)
            path = HY2.owned(directory, name)
            old = path.read_bytes()
            source = owner.transform(prior, name, old, reverse=True)
            changes.append((path, old, owner.transform(following, name, source)))
            owner.upgrade_prepared_file(following, prior, directory, name)
            prior = following
        owner.verify(vendor, modules=(_PRE_SOCKET_QUIC, _PRE_MASK_HY2))
    except BaseException:
        for path, original, expected in reversed(changes):
            if not path.is_symlink() and path.read_bytes() == expected:
                path.write_bytes(original)
        raise


def _prepare_before_sender(vendor):
    vendor = Path(vendor).resolve()
    directory = vendor / _PRE_MASK_HY2['copy']
    owner = HY2.OWNER
    if directory.exists():
        sender = HY2.owned(directory, _BBR_SENDER)
        if owner.git_blob(sender.read_bytes()) != _PRE_MASK_HY2['guards'][_BBR_SENDER]:
            if not HY2.plan(vendor)[4]:
                raise ValueError('Desktop Hysteria2 routing is missing')
            owner.verify(vendor, modules=(_PRE_SEND_QUIC, _PRE_MASK_HY2))
            return

    # Validate the full previous representation, even for an older build
    # which also needs its credit and receive-queue migrations.
    _prepare_before_pacing(vendor)
    sender = HY2.owned(directory, _BBR_SENDER)
    before = sender.read_bytes()
    wanted = owner.transform(_PRE_MASK_HY2, _BBR_SENDER, before)
    try:
        owner.upgrade_prepared_file(_PRE_MASK_HY2, PRE_PACING_HY2, directory, _BBR_SENDER)
        owner.verify(vendor, modules=(_PRE_SEND_QUIC, _PRE_MASK_HY2))
    except BaseException:
        if not sender.is_symlink() and sender.read_bytes() == wanted:
            sender.write_bytes(before)
        raise


def _prepare_before_pacing(vendor):
    vendor = Path(vendor).resolve()
    directory = vendor / _PRE_SEND_QUIC['copy']
    owner = HY2.OWNER
    if directory.exists() and owner.git_blob(HY2.owned(directory, 'buffer_pool.go').read_bytes()) != _PRE_SEND_QUIC['guards']['buffer_pool.go']:
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop Hysteria2 routing is missing')
        try:
            owner.verify(vendor, modules=(_PRE_SEND_QUIC, PRE_PACING_HY2))
        except ValueError:
            # A compact receive pool can predate this credit adjustment.
            # Verify that entire revision before replacing just its flow file.
            owner.verify(vendor, modules=(_BEFORE_RECOVERY, PRE_PACING_HY2))
            name = 'flow_controller_base.go'
            path = HY2.owned(directory, name)
            old = path.read_bytes()
            source = owner.transform(_BEFORE_RECOVERY, name, old, reverse=True)
            wanted = owner.transform(_PRE_SEND_QUIC, name, source)
            try:
                owner.upgrade_prepared_file(_PRE_SEND_QUIC, _BEFORE_RECOVERY, directory, name)
                owner.verify(vendor, modules=(_PRE_SEND_QUIC, PRE_PACING_HY2))
            except BaseException:
                if not path.is_symlink() and path.read_bytes() == wanted:
                    path.write_bytes(old)
                raise
        return

    prepare_desktop_dispatch(vendor, DISPATCH_QUIC)
    changes = []
    try:
        for prior, new, name in ((DISPATCH_QUIC, POOL_QUIC, 'buffer_pool.go'),
                                 (POOL_QUIC, _PRE_SEND_QUIC, 'sys_conn.go')):
            path = HY2.owned(directory, name)
            original = path.read_bytes()
            source = owner.transform(prior, name, original, reverse=True)
            changes.append((path, original, owner.transform(new, name, source)))
            owner.upgrade_prepared_file(new, prior, directory, name)
        owner.verify(vendor, modules=(_PRE_SEND_QUIC, PRE_PACING_HY2))
    except BaseException:
        for path, original, expected in reversed(changes):
            if not path.is_symlink() and path.read_bytes() == expected:
                path.write_bytes(original)
        raise


def prepare_desktop_dispatch(vendor, datagram_spec):
    vendor = Path(vendor).resolve()
    revisions = (
        (datagram_spec, HY2.OWNER.QUIC, 'datagram_queue.go'),
        (PRE_PACING_HY2, DESKTOP_HY2, HY2_PACKETS),
    )
    def verify():
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop Hysteria2 routing is missing')
        HY2.OWNER.verify(vendor, modules=(datagram_spec, PRE_PACING_HY2))

    # Never accept a partial or edited projection as an upgrade source.
    datagrams = vendor / datagram_spec['copy']
    if datagrams.exists() and HY2.OWNER.git_blob(HY2.owned(datagrams, 'datagram_queue.go').read_bytes()) != datagram_spec['guards']['datagram_queue.go']:
        # The previous desktop burst module has a different QUIC digest
        # from the mobile module. Upgrade only its known TCP helper, and
        # roll back if any other input differs from the complete projection.
        helper = HY2.owned(vendor, PRE_PACING_HY2['copy'] + '/' + HY2.HELPER)
        old = helper.read_bytes()
        flow = HY2.owned(datagrams, 'flow_controller_base.go')
        old_flow = flow.read_bytes()
        def verify_or_upgrade_credit():
            try:
                verify()
            except ValueError:
                if not HY2.plan(vendor)[4]:
                    raise
                for prior in (PRE_RECOVERY_BURST_QUIC, PRE_STARVATION_BURST_QUIC, PRE_LEAD_BURST_QUIC, PRE_REFILL_BURST_QUIC, PRIOR_BURST_QUIC):
                    try:
                        HY2.OWNER.verify(vendor, modules=(prior, PRE_PACING_HY2))
                        break
                    except ValueError:
                        continue
                else:
                    raise ValueError('Unexpected desktop QUIC input')
                source = HY2.OWNER.transform(prior, 'flow_controller_base.go', old_flow, reverse=True)
                expected = HY2.OWNER.transform(datagram_spec, 'flow_controller_base.go', source)
                try:
                    HY2.OWNER.upgrade_prepared_file(datagram_spec, prior, datagrams, 'flow_controller_base.go')
                    verify()
                except BaseException:
                    if not flow.is_symlink() and flow.read_bytes() == expected:
                        flow.write_bytes(old_flow)
                    raise

        # These versions use the same authenticated packet dispatcher.
        # The primary-window change touches only the original outbound.
        # Do not accept a partial edit, including when upgrading both the
        # TCP session helper and the primary selector in one preparation.
        _, primary, expected, template, prepared, upgrading = HY2.plan(vendor)
        original = primary.read_bytes()
        if not prepared and (not upgrading or hashlib.sha256(original).hexdigest() != HY2.PRIOR_OPEN):
            raise ValueError('Unexpected desktop Hysteria2 version')
        replace_helper = hashlib.sha256(old).hexdigest() in (HY2.PRIMARY_HELPER_SHA256, HY2.FOUR_SLOT_HELPER_SHA256)
        if not replace_helper and old != template:
            raise ValueError('Unexpected desktop Hysteria2 session helper')
        try:
            if not prepared:
                if primary.is_symlink() or primary.read_bytes() != original:
                    raise ValueError('Hysteria2 outbound changed during upgrade')
                primary.write_bytes(expected)
            if replace_helper:
                if helper.is_symlink() or helper.read_bytes() != old:
                    raise ValueError('Hysteria2 session helper changed during upgrade')
                helper.write_bytes(template)
            verify_or_upgrade_credit()
        except BaseException:
            if replace_helper and not helper.is_symlink() and helper.read_bytes() == template:
                helper.write_bytes(old)
            if not prepared and not primary.is_symlink() and primary.read_bytes() == expected:
                primary.write_bytes(original)
            raise
        return
    prepare_ordered_hy2(vendor)
    for new, prior, name in revisions:
        HY2.OWNER.upgrade_prepared_file(new, prior, vendor/new['copy'], name)
    verify()



# A Linux socket creator re-execs this packaged runtime for every protected
# connection. Initializing both tables for all Unicode code points consumed
# most of its launch time, even if it never rendered a single character.
# Keep the dependency's exact width calculation, filling one page on demand.
DISPLAY_WIDTH = {
    'module': 'github.com/mattn/go-runewidth',
    'version': 'v0.0.27',
    'sum': 'h1:Feg/Oou5zI/wnpgDF6omIU0OokC9GxLC/WRknhVlIR0=',
    'copy': 'routervpn-display-width',
    'guards': {'runewidth.go': 'd977fb872a5e9d0eecd23c0b5b9f786abfe314de'},
    'patches': {'runewidth.go': (
        ('\t"sort"\n\t"strings"\n', '\t"sort"\n\t"strings"\n\t"sync"\n'),
        ('\tinitStrictWidthLUT()\n\thandleEnv()', '\thandleEnv()'),
        ('''func initStrictWidthLUT() {
	for i := range strictWidthLUT[0] {
		r := rune(i)
		strictWidthLUT[0][i] = byte(runeWidthNoLUT(r, false, true))
		strictWidthLUT[1][i] = byte(runeWidthNoLUT(r, true, true))
	}
}''', '''const routerVPNWidthPage = 256

var routerVPNWidthPages [len(strictWidthLUT[0]) / routerVPNWidthPage]sync.Once

func routerVPNEnsureWidth(r rune) {
	page := int(r) / routerVPNWidthPage
	routerVPNWidthPages[page].Do(func() {
		start := page * routerVPNWidthPage
		for i := start; i < start+routerVPNWidthPage; i++ {
			strictWidthLUT[0][i] = byte(runeWidthNoLUT(rune(i), false, true))
			strictWidthLUT[1][i] = byte(runeWidthNoLUT(rune(i), true, true))
		}
	})
}'''),
        ('\tif c.StrictEmojiNeutral {\n\t\tif c.EastAsianWidth {',
         '\tif c.StrictEmojiNeutral {\n\t\trouterVPNEnsureWidth(r)\n\t\tif c.EastAsianWidth {'),
    )},
    'extra': {},
}


def prepare_native(vendor, xray, *, env=None):
    vendor = vendor.resolve()
    xray = xray.resolve()
    # Validate both immutable checkouts before changing either dependency tree.
    XRAY.checkout(vendor, CORE, 'github.com/sagernet/sing-box')
    XRAY.checkout(xray, XRAY.XRAY_PIN, 'github.com/xtls/xray-core')
    prepare(vendor)
    prepare_desktop_hy2(vendor)
    WHITENING.prepare(vendor)
    XRAY.prepare(vendor, xray)
    PQ.prepare(vendor)
    COMPOSITE.prepare(vendor)
    OPENVPN_CLOSE.prepare(vendor)
    STRATEGY.prepare(vendor, mobile=False)
    SERVER_TOR.prepare(vendor, env=env)
    SERVER_CHAIN.prepare(vendor)
    HY2.OWNER.prepare(vendor, modules=(DISPLAY_WIDTH,))
    subprocess.run(['go','mod','edit','-require=github.com/xtls/xray-core@'+XRAY_VERSION],cwd=vendor,check=True,env=env)
    subprocess.run(['go','mod','edit','-replace=github.com/xtls/xray-core='+str(xray)],cwd=vendor,check=True,env=env)
    license = xray/'LICENSE'
    if not license.is_file() or license.is_symlink() or license.stat().st_size < 100:
        raise ValueError('Pinned native Xray license missing')
    (vendor/'routervpn-xray-LICENSE.txt').write_bytes(license.read_bytes())
    print('Private native Xray relay:', XRAY.XRAY_PIN, digest())

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vendor',type=Path,nargs='?')
    parser.add_argument('xray',type=Path,nargs='?')
    parser.add_argument('--digest',action='store_true')
    args=parser.parse_args()
    if args.digest: print(digest())
    elif args.vendor and args.xray: prepare_native(args.vendor,args.xray)
    else: parser.error('verified native core and Xray checkouts, or --digest, are required')
