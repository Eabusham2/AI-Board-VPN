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
    files = [Path(__file__).resolve(), BURST_TEMPLATE, *sorted((ROOT / 'mobile/relay').glob('*.tmpl'))] + HY2.inputs() + AMNEZIA.inputs() + XRAY.sources() + WHITENING.inputs() + PQ.inputs() + COMPOSITE.inputs() + OPENVPN_CLOSE.inputs() + OPENVPN_REMOTE.inputs() + STRATEGY.inputs() + SERVER_TOR.inputs() + SERVER_CHAIN.inputs()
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
BURST_HY2 = HY2.OWNER.previous_module_copy(PRE_PACING_HY2)
BURST_HY2['guards'][_BBR_SENDER] = 'f5c7d83ca3d0867be0832e2312e86260a4a31269'
BURST_HY2['patches'][_BBR_SENDER] = (
    ('\tb.pacer.SentPacket(sentTime, bytes)\n',
     '\tif isRetransmittable {\n\t\tb.pacer.SentPacket(sentTime, bytes)\n\t}\n'),
)


def prepare_desktop_hy2(vendor):
    vendor = Path(vendor).resolve()
    directory = vendor / BURST_HY2['copy']
    owner = HY2.OWNER
    if directory.exists():
        sender = HY2.owned(directory, _BBR_SENDER)
        if owner.git_blob(sender.read_bytes()) != BURST_HY2['guards'][_BBR_SENDER]:
            if not HY2.plan(vendor)[4]:
                raise ValueError('Desktop Hysteria2 routing is missing')
            owner.verify(vendor, modules=(BURST_QUIC, BURST_HY2))
            return

    # Validate the full previous representation, even for an older build
    # which also needs its credit and receive-queue migrations.
    _prepare_before_pacing(vendor)
    sender = HY2.owned(directory, _BBR_SENDER)
    before = sender.read_bytes()
    wanted = owner.transform(BURST_HY2, _BBR_SENDER, before)
    try:
        owner.upgrade_prepared_file(BURST_HY2, PRE_PACING_HY2, directory, _BBR_SENDER)
        owner.verify(vendor, modules=(BURST_QUIC, BURST_HY2))
    except BaseException:
        if not sender.is_symlink() and sender.read_bytes() == wanted:
            sender.write_bytes(before)
        raise


def _prepare_before_pacing(vendor):
    vendor = Path(vendor).resolve()
    directory = vendor / BURST_QUIC['copy']
    owner = HY2.OWNER
    if directory.exists() and owner.git_blob(HY2.owned(directory, 'buffer_pool.go').read_bytes()) != BURST_QUIC['guards']['buffer_pool.go']:
        if not HY2.plan(vendor)[4]:
            raise ValueError('Desktop Hysteria2 routing is missing')
        try:
            owner.verify(vendor, modules=(BURST_QUIC, PRE_PACING_HY2))
        except ValueError:
            # A compact receive pool can predate this credit adjustment.
            # Verify that entire revision before replacing just its flow file.
            owner.verify(vendor, modules=(_BEFORE_RECOVERY, PRE_PACING_HY2))
            name = 'flow_controller_base.go'
            path = HY2.owned(directory, name)
            old = path.read_bytes()
            source = owner.transform(_BEFORE_RECOVERY, name, old, reverse=True)
            wanted = owner.transform(BURST_QUIC, name, source)
            try:
                owner.upgrade_prepared_file(BURST_QUIC, _BEFORE_RECOVERY, directory, name)
                owner.verify(vendor, modules=(BURST_QUIC, PRE_PACING_HY2))
            except BaseException:
                if not path.is_symlink() and path.read_bytes() == wanted:
                    path.write_bytes(old)
                raise
        return

    prepare_desktop_dispatch(vendor, DISPATCH_QUIC)
    changes = []
    try:
        for prior, new, name in ((DISPATCH_QUIC, POOL_QUIC, 'buffer_pool.go'),
                                 (POOL_QUIC, BURST_QUIC, 'sys_conn.go')):
            path = HY2.owned(directory, name)
            original = path.read_bytes()
            source = owner.transform(prior, name, original, reverse=True)
            changes.append((path, original, owner.transform(new, name, source)))
            owner.upgrade_prepared_file(new, prior, directory, name)
        owner.verify(vendor, modules=(BURST_QUIC, PRE_PACING_HY2))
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
