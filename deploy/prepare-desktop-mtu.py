#!/usr/bin/env python3
"""Prepare exclusive native desktop TUN creation in the pinned dependency."""
from pathlib import Path
import json
import hashlib
import subprocess
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
MODULE = 'github.com/sagernet/sing-tun'
VERSION = 'v0.9.3'
spec = importlib.util.spec_from_file_location('desktop_retained_tun', ROOT/'deploy/prepare-retained-tun.py')
RETAINED = importlib.util.module_from_spec(spec)
spec.loader.exec_module(RETAINED)

# Exact v0.9.3 source, before the existing owned-interface and receipt transforms.
# An occupied route belongs to its existing owner; an MTU successor is started
# only after the original TUN has closed, so EEXIST cannot authorize takeover.
LINUX_SOURCE_SHA256 = '6cbe2a62823471888abaaf7a32d0613d96ea3acb22b01d3e8f4b6142767f9c1b'
DARWIN_SOURCE_SHA256 = '0676cdec64934d98461e87b625675f5b0d3d2281f3f4126005df5473f19bde61'
DARWIN_ROUTE_TAKEOVER = b'''				if err != nil {
					if errors.Is(err, unix.EEXIST) {
						err = execRoute(unix.RTM_DELETE, false, 0, destination, gateway)
						if err != nil {
							return E.Cause(err, "remove existing route: ", destination)
						}
						err = execRoute(unix.RTM_ADD, t.options.InterfaceScope, interfaceIndex, destination, gateway)
						if err != nil {
							return E.Cause(err, "re-add route: ", destination)
						}
					} else {
						return E.Cause(err, "add route: ", destination)
					}
				}'''
DARWIN_ROUTE_REFUSAL = b'''				if err != nil {
					return E.Cause(err, "add route: ", destination)
				}'''


SYSTEM_SOURCE_SHA256 = 'c54e4eadbd7bda02716294591fb263e7a1fa55afa17c0901d8f75ce3f96fe800'


MIXED_SOURCE_SHA256 = 'd817033cd394856bb1ee70c11d129135160c62702b959082b7785a9bebacdc24'


FLOW_SOURCE_SHA256 = 'bdfc3bac4b20749310d9c61ce758fbd3c98ed2dff0fc613205f1d0319dded09e'


def desktop_nat_patch(raw):
    """Keep the desktop reverse index in the original NAT table's critical sections."""
    raw = RETAINED.flow_nat_patch(raw)
    patches = (
        (b'type portNAT struct {', b'type portNAT struct {\n\troutervpnReturns routervpnReturnIndex'),
        (b'func (n *portNAT) lookup(key flowKey) *forwardFlow {',
         b'''func (n *portNAT) lookup(key flowKey) *forwardFlow {
	if key.protocol == uint8(header.TCPProtocolNumber) {
		if f := n.routervpnReturns.find(key); f != nil {
			return f
		}
	}'''),
        (b'\tshard.flows[key] = flow\n',
         b'\tshard.flows[key] = flow\n\tn.routervpnReturns.install(n, key, flow)\n'),
        (b'\tdelete(shard.flows, key)\n',
         b'\tdelete(shard.flows, key)\n\tn.routervpnReturns.remove(key)\n'),
    )
    for before, after in patches:
        if raw.count(before) != 1:
            raise ValueError('Pinned desktop reverse flow boundary changed')
        raw = raw.replace(before, after, 1)
    return raw


def desktop_flow_patch(raw):
    if hashlib.sha256(raw).hexdigest() != FLOW_SOURCE_SHA256:
        raise ValueError('Pinned desktop flow dispatcher changed')
    patches = (
        (b'\tparsed, ok := parseForwardPacket(packet)\n',
         b'''	if d.routervpnMappedTCP.Load() && d.routervpnForwardTCP(packet) {
		return true
	}
	parsed, ok := parseForwardPacket(packet)
'''),
        (b'\td.stagePort(flow.nat, raw)\n}', b'\td.routervpnStageForward(flow, raw)\n}'),
        (b'type flowEntry struct {', b'type flowEntry struct {\n\troutervpnFinish routervpnTCPFinish'),
        (b"""			if packet.tcpFlags&header.TCPFlagRst != 0 {
				d.forwardToPort(flow, packet, raw)
				flow.close(FlowCloseReset)""", b"""			if entry.routervpnFinish.waiting && !routervpnResetOnly(packet) {
				return true
			}
			if packet.tcpFlags&header.TCPFlagRst != 0 {
				earlier := entry.routervpnFinish.earlierReset(packet, now)
				d.forwardToPort(flow, packet, raw)
				if earlier {
					entry.routervpnFinish.waiting = true
					return true
				}
				flow.close(FlowCloseReset)"""),
        (b'\t\t\t\tflow.finForward.Store(true)', b"""				if flow.routervpnForward.port != 0 {
					entry.routervpnFinish.observe(packet, now)
				}
				flow.finForward.Store(true)"""),
        (b'func (d *ForwardDispatcher) entryExpired(entry *flowEntry, now int64) bool {', b"""func (d *ForwardDispatcher) entryExpired(entry *flowEntry, now int64) bool {
	if entry.action == ActionFlow && entry.routervpnFinish.waiting {
		return now >= entry.routervpnFinish.until
	}"""),
        (b'switch r.classifyReturn(packets[0], natList, revMap, headroom, now) {',
         b'switch r.routervpnBatchDecision(packets[0], natList, revMap, headroom, now, r.routervpnSynchronous()) {'),
        (b'type ForwardDispatcher struct {', b'type ForwardDispatcher struct {\n\troutervpnNextUploadSignal atomic.Int64\n\troutervpnMappedTCP atomic.Bool'),
        (b'type forwardFlow struct {', b'type forwardFlow struct {\n\troutervpnForward, routervpnReverse routervpnTCPDelta\n\troutervpnUpload *routervpnUploadFlight'),
        (b"""		entry.idle = d.flowIdle(flow)
		entry.deadline = now + int64(entry.idle)
		d.forwardToPort(flow, packet, raw)""", b"""		entry.idle = d.flowIdle(flow)
		entry.deadline = now + int64(entry.idle)
		if flight := flow.routervpnUpload; flight != nil && (flow.effectiveMTU == 0 || uint32(len(raw)) <= flow.effectiveMTU) {
			flight.sentPacket(header.IPv4(raw), header.TCP(packet.transport), now)
		}
		d.forwardToPort(flow, packet, raw)"""),
        (b"""	if f.established.CompareAndSwap(false, true) && f.tracker != nil {""",
         b"""	if f.routervpnUpload != nil {
		f.routervpnUpload.acknowledged(header.TCP(packet.transport), now)
	}
	if f.established.CompareAndSwap(false, true) && f.tracker != nil {"""),
        (b'\tnat.insert(reverseKey, flow)', b"""	if d.returnPath.routervpnSynchronous() {
		flow.routervpnPrepareTCP()
		if flight := flow.routervpnUpload; flight != nil {
			flight.linkDeadline = &d.routervpnNextUploadSignal
			d.routervpnMappedTCP.Store(true)
		}
	}
	nat.insert(reverseKey, flow)"""),
        (b'\t} else {\n\t\tapplyRewrite(packet, &flow.forwardRule)', b'\t} else if !flow.routervpnForward.apply(packet, false) {\n\t\tapplyRewrite(packet, &flow.forwardRule)'),
        (b'\t} else {\n\t\tapplyRewrite(&parsed, &flow.reverseRule)', b'\t} else if !flow.routervpnReverse.apply(&parsed, true) {\n\t\tapplyRewrite(&parsed, &flow.reverseRule)'),
        (b"""	var writeBatch [][]byte
	for _, raw := range packets {
		switch r.classifyReturn(raw, natList, revMap, headroom, now) {""", b"""	var writeBatch [][]byte
	// A whole batch of mapped returns can use its original vector. On
	// the first exception separate the prefix before compacting the input.
	borrow := r.routervpnSynchronous()
	if borrow {
		writeBatch = packets[:0]
	}
	for i, raw := range packets {
		decision := r.routervpnBatchDecision(raw, natList, revMap, headroom, now, borrow)
		if borrow && decision != returnWrite {
			borrow = false
			writeBatch = nil
			if i > 0 {
				writeBatch = make([][]byte, i, len(packets))
				copy(writeBatch, packets[:i])
			}
		}
		switch decision {"""),
    )
    for before, after in patches:
        if raw.count(before) != 1:
            raise ValueError('Pinned packet mapping boundary changed')
        raw = raw.replace(before, after, 1)
    return raw


def linux_batch_reader(raw, mixed):
    """Share the kernel TCP return path without changing mixed UDP dispatch."""
    receiver, system, slot = (('m', 'm.System', 'm.mtu+PacketOffset+m.frontHeadroom') if mixed else
                              ('s', 's', 's.mtu+s.frontHeadroom'))
    init = f'\tpacketSizes := make([]int, batchSize)\n\tfor i := range packetBuffers {{\n\t\tpacketBuffers[i] = make([]byte, {slot})'
    batch = f'linuxTUN.BatchRead(packetBuffers, {receiver}.frontHeadroom, packetSizes)'
    source = f"""	packetSizes := make([]int, batchSize)
	readBatch := linuxTUN.BatchRead
	if owner, ok := linuxTUN.(interface {{
		routervpnReplyReader(*System) func([][]byte, int, []int) (int, error)
	}}); ok {{
		if read := owner.routervpnReplyReader({system}); read != nil {{
			readBatch = read
		}}
	}}
	slotLen := {slot}
	slotCap := slotLen
	if link, ok := linuxTUN.(interface{{ routervpnPairReturns(*System) bool }}); ok && link.routervpnPairReturns({system}) {{
		slotCap += slotLen
	}}
	for i := range packetBuffers {{
		packetBuffers[i] = make([]byte, slotLen, slotCap)"""
    if raw.count(init.encode()) != 1 or raw.count(batch.encode()) != 1:
        raise ValueError('Pinned Linux batched TUN reader changed')
    return raw.replace(init.encode(), source.encode()).replace(batch.encode(), batch.replace('linuxTUN.BatchRead', 'readBatch').encode())


def mixed_reader_patch(raw):
    if hashlib.sha256(raw).hexdigest() != MIXED_SOURCE_SHA256:
        raise ValueError('Pinned native mixed stack source changed')
    return linux_batch_reader(raw, mixed=True)


def system_nat_patch(raw):
    """Release a local TCP match before its translated port is reused."""
    if hashlib.sha256(raw).hexdigest() != 'a6f46d1acc785c1c9b3746047bf7a48202d03e7efa13ff4d0a1eabb8b42f8e77':
        raise ValueError('Pinned TCP session source changed')
    edits = (
        (b'type TCPSession struct {', b'''type TCPSession struct {
	// Guarded by TCPNat.portAccess. Only the owned Linux proxy installs it.
	routervpnKernel interface {
		routervpnIdleFor() (time.Duration, bool)
		routervpnRemove()
	}'''),
        (b'		if now.Sub(e.session.LastActive) > n.timeout {', b'''		// Purge may have retired the snapshot between the two passes.
		if n.portMap[e.port] == e.session && now.Sub(e.session.LastActive) > n.timeout {
			if k := e.session.routervpnKernel; k != nil {
				if idle, ok := k.routervpnIdleFor(); ok && idle <= n.timeout {
					e.session.LastActive = time.Now().Add(-idle)
					e.session.Unlock()
					continue
				}
				k.routervpnRemove()
				e.session.routervpnKernel = nil
			}'''),
        (b'	clear(n.portMap)', b'''	for _, session := range n.portMap {
		if k := session.routervpnKernel; k != nil {
			k.routervpnRemove()
			session.routervpnKernel = nil
		}
	}
	clear(n.portMap)'''),
    )
    for before, after in edits:
        if raw.count(before) != 1:
            raise ValueError('TCP session lifetime changed')
        raw = raw.replace(before, after, 1)
    return raw


def system_reader_patch(raw):
    """Bound the local TUN sender only after the system stack resolves its NAT session."""
    if hashlib.sha256(raw).hexdigest() != SYSTEM_SOURCE_SHA256:
        raise ValueError('Pinned native system stack source changed')
    original = b'\t\tgo s.handler.NewConnectionEx(s.ctx, conn, M.SocksaddrFromNetIP(session.Source), M.SocksaddrFromNetIP(session.Destination), nil)'
    if raw.count(original) != 1:
        raise ValueError('Expected exactly one accepted system TUN connection handoff')
    close = b'func (s *System) Close() error {'
    if raw.count(close) != 1:
        raise ValueError('System TCP completion boundary changed')
    raw = raw.replace(close, close + b"""
	if owner, ok := s.tun.(interface{ routervpnStopLocalReturn() error }); ok {
		_ = owner.routervpnStopLocalReturn()
	}""", 1)
    raw = linux_batch_reader(raw, mixed=False)
    edits = (
        (b'\tcase header.ICMPv4ProtocolNumber:\n\t\tif destination == s.inet4Address {',
         b"""		if s.routervpnAccepted4 != nil && s.routervpnAccepted4(ipHdr) {
			return false
		}
	case header.ICMPv4ProtocolNumber:
		if destination == s.inet4Address {"""),
        (b'type System struct {', b'type System struct {\n\troutervpnAccepted4 func(header.IPv4) bool\n\troutervpnReply4      func(header.IPv4, header.TCP, *TCPSession)'),
        (b'\tpacketBuffer := make([]byte, s.mtu+PacketOffset)', b"""	if link, ok := s.tun.(interface {
		routervpnStreamReplies(*System) func(header.IPv4, header.TCP, *TCPSession)
	}); ok {
		s.routervpnReply4 = link.routervpnStreamReplies(s)
	}
	packetBuffer := make([]byte, s.mtu+PacketOffset)"""),
        (b'\t\trewriteIPv4TCP(ipHdr, tcpHdr, s.txChecksumOffload,\n\t\t\tsession.Destination.Addr(),', b"""		if s.routervpnReply4 != nil && ipHdr[0] == 0x45 && !ipHdr.More() && ipHdr.FragmentOffset() == 0 && len(tcpHdr) >= header.TCPMinimumSize {
			s.routervpnReply4(ipHdr, tcpHdr, session)
			return true, nil
		}
		rewriteIPv4TCP(ipHdr, tcpHdr, s.txChecksumOffload,
			session.Destination.Addr(),"""),
    )
    for before, after in edits:
        if raw.count(before) != 1:
            raise ValueError('Pinned scalar TUN reply boundary changed')
        raw = raw.replace(before, after, 1)
    return raw.replace(original, b"""		if link, ok := s.tun.(interface{ routervpnLocalWindow(*System, net.Conn) }); ok {
			link.routervpnLocalWindow(s, conn)
		}
		if link, ok := s.tun.(interface{ routervpnTrackLocalTCP(*System, *TCPNat, *TCPSession, net.Conn) }); ok {
			link.routervpnTrackLocalTCP(s, tcpNat, session, conn)
		}
""" + original, 1)


def darwin_route_conflict_patch(raw):
    if hashlib.sha256(raw).hexdigest() != DARWIN_SOURCE_SHA256:
        raise ValueError('Pinned Darwin route source changed')
    if raw.count(DARWIN_ROUTE_TAKEOVER) != 1 or raw.count(b'\t"errors"\n') != 1 or raw.count(b'errors.') != 1:
        raise ValueError('Pinned Darwin EEXIST boundary changed')
    return raw.replace(DARWIN_ROUTE_TAKEOVER, DARWIN_ROUTE_REFUSAL, 1).replace(b'\t"errors"\n', b'', 1)


def network_receipt_patch(name, raw):
    if name not in ('tun_linux.go', 'tun_windows.go', 'tun_darwin.go'):
        return raw
    patches = [(b'type NativeTun struct {', b'type NativeTun struct {\n\troutervpnNetwork routerVPNNativeNetworkLedger')]
    if name == 'tun_linux.go':
        raw = linux_retirement_patch(raw)
    elif name == 'tun_windows.go':
        if raw.count(b'addRouteList(luid, routeRanges, gateway4, gateway6, 0)') != 2:
            raise ValueError('Pinned Windows route-list callers changed')
        raw = raw.replace(b'addRouteList(luid, routeRanges, gateway4, gateway6, 0)', b't.routervpnAddRouteList(luid, routeRanges, gateway4, gateway6, 0)')
        patches += [
            (b'func addRouteList(luid winipcfg.LUID,', b'func (t *NativeTun) routervpnAddRouteList(luid winipcfg.LUID,'),
            (b'''\t\terr = row.Create()
\t\tif err != nil {
\t\t\treturn err
\t\t}
\t}''', b'''\t\terr = row.Create()
\t\tif err != nil {
\t\t\treturn err
\t\t}
\t\tt.routervpnWindowsAdded(row)
\t}'''),
        ]
    else:
        # The conflict transform refuses an occupied route before this
        # observational wrapper records successful, uniquely observed adds.
        if raw.count(b'err = execRoute(') != 2:
            raise ValueError('Pinned Darwin route callers changed')
        raw = raw.replace(b'err = execRoute(', b'err = t.routervpnExecRoute(')
    for before, after in patches:
        if raw.count(before) != 1:
            raise ValueError('Pinned desktop routing receipt boundary changed: '+name)
        raw = raw.replace(before, after)
    return raw


# sing-tun v0.9.7 (dcdf1d3ba7de) lets the next read resume at the
# first unconsumed segment. Retain the original GSOSplit API for other
# callers and verify the complete source on both sides of the projection.
def offload_patch(raw):
    if hashlib.sha256(raw).hexdigest() != '5cc9994ddfe8a4900658aa2e766ce1b55330221a0b307c8328814ca6334f3a0a':
        raise ValueError('Pinned segmentation helper changed')
    for before, after in (
        (b'func GSOSplit(in []byte, options GSOOptions, outBufs [][]byte, sizes []int, outOffset int) (int, error) {\n',
         b'func GSOSplit(in []byte, options GSOOptions, outBufs [][]byte, sizes []int, outOffset int) (int, error) {\n\treturn routervpnSplitFrom(in, options, 0, outBufs, sizes, outOffset)\n}\n\nfunc routervpnSplitFrom(in []byte, options GSOOptions, segment int, outBufs [][]byte, sizes []int, outOffset int) (int, error) {\n'),
        (b'\t\t\tbinary.BigEndian.PutUint16(in[cSumAt:], ^checksum.Checksum(in[options.CsumStart:], initial))\n',
         b'\t\t\ttransportChecksum := ^checksum.Checksum(in[options.CsumStart:], initial)\n\t\t\tif transportChecksum == 0 {\n\t\t\t\ttransportChecksum = 0xffff\n\t\t\t}\n\t\t\tbinary.BigEndian.PutUint16(in[cSumAt:], transportChecksum)\n'),
        (b'\tnextSegmentDataAt := int(options.HdrLen)\n',
         b'\tnextSegmentDataAt := int(options.HdrLen) + segment*int(options.GSOSize)\n'),
        (b'\t\t\treturn i - 1, ErrTooManySegments\n',
         b'\t\t\treturn i, ErrTooManySegments\n'),
        (b'\t\t\tif i > 0 {\n',
         b'\t\t\tif segment+i > 0 {\n'),
        (b'\t\t\t\tid += uint16(i)\n',
         b'\t\t\t\tid += uint16(segment + i)\n'),
        (b'\t\t\ttcpSeq := firstTCPSeqNum + uint32(options.GSOSize*uint16(i))\n',
         b'\t\t\ttcpSeq := firstTCPSeqNum + uint32(options.GSOSize)*uint32(segment+i)\n'),
        (b'\t\ttransportCSum = ^checksum.Checksum(out[options.CsumStart:totalLen], transportCSum)\n',
         b'\t\ttransportCSum = ^checksum.Checksum(out[options.CsumStart:totalLen], transportCSum)\n\t\tif transportCSum == 0 {\n\t\t\ttransportCSum = 0xffff\n\t\t}\n'),
    ):
        if raw.count(before) != 1:
            raise ValueError('Unexpected segmentation source')
        raw = raw.replace(before, after, 1)
    if hashlib.sha256(raw).hexdigest() != 'ce61c72983d433dde73f47cc6ecce328ae4938ba0816d837c7229187acd0a8c1':
        raise ValueError('Unexpected segmentation result')
    return raw


def linux_retirement_patch(raw):
    if hashlib.sha256(raw).hexdigest() != LINUX_SOURCE_SHA256:
        raise ValueError('Pinned Linux native lifecycle source changed')
    def replace(before, after):
        nonlocal raw
        if raw.count(before) != 1:
            raise ValueError('Pinned Linux successful-call retirement boundary changed: '+before[:80].decode())
        raw = raw.replace(before, after, 1)

    def function(name, body):
        nonlocal raw
        start = raw.index(b'func (t *NativeTun) '+name+b'(')
        end = raw.find(b'\nfunc ', start+1)
        if end < 0:
            end = len(raw)
        raw = raw[:start]+body+raw[end:]

    function(b'Read', b'''func (t *NativeTun) Read(p []byte) (int, error) {
	if !t.vnetHdr {
		return t.tunFile.Read(p)
	}
	var sizes [1]int
	_, err := t.BatchRead([][]byte{p}, 0, sizes[:])
	if errors.Is(err, syscall.EBADFD) {
		err = os.ErrClosed
	}
	return sizes[0], err
}

// handleVirtioRead splits the full input for one-shot callers.
''')
    function(b'BatchRead', b'''func (t *NativeTun) BatchRead(buffers [][]byte, offset int, readN []int) (int, error) {
	return t.routervpnReadBatch(buffers, offset, readN, nil)
}
''')
    replace(b'pendingLength       int', b'pendingLength       int\n\troutervpnSegment     int\n\troutervpnBulkRead    bool\n\troutervpnPacketMTU   int')
    replace(b'type NativeTun struct {', b'type NativeTun struct {\n\troutervpnRetirement routerVPNLinuxRetirement\n\troutervpnResolver routerVPNLinuxResolver\n\troutervpnOwnedIndex int\n\troutervpnPressure func() bool\n\troutervpnNaiveVNET bool')
    # Preserve UDP and DNS datagram boundaries for the Naive TCP path.
    replace(b'\t} else {\n\t\terr = setUDPOffload(t.tunFd)',
            b'\t} else if t.routervpnNaiveVNET {\n\t\tt.gro.disableUDPGRO()\n\t} else {\n\t\terr = setUDPOffload(t.tunFd)')
    # Only the locally owned Linux virtual interface can receive this callback.
    replace(b'\t\terr := handleGRO(buffers, offset, t.tcpGROTable, t.udpGROTable, t.gro, &t.gsoToWrite)',
            b'\t\tif take := t.routervpnPressure; take != nil && offset >= virtioNetHdrLen && t.options.RouterVPNNetworkLifetime.Err() == nil {\n'
            b'\t\t\tfor _, b := range buffers {\n'
            b'\t\t\t\tif len(b) > offset && routervpnSignalReceiver(b[offset:], take) { break }\n'
            b'\t\t\t}\n'
            b'\t\t}\n'
            b'\t\terr := handleGRO(buffers, offset, t.tcpGROTable, t.udpGROTable, t.gro, &t.gsoToWrite)')
    replace(b'flags := unix.IFF_TUN | unix.IFF_NO_PI', b'flags := unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL')
    replace(b'unix.Open(controlPath, unix.O_RDWR, 0)', b'unix.Open(controlPath, unix.O_RDWR|unix.O_CLOEXEC, 0)')
    replace(b'\t\tunix.Close(fd)\n\t\treturn 0, E.Cause(err, "set nonblock")', b'\t\treturn fd, E.Cause(err, "set nonblock")')
    raw = raw.replace(b'return 0, E.Cause(err, "create ifreq")', b'return -1, E.Cause(err, "create ifreq")')
    raw = raw.replace(b'return 0, E.Cause(err, "TUNSETIFF")', b'return -1, E.Cause(err, "TUNSETIFF")')
    start = raw.index(b'\t\t\ttunFd, err := open(options.Name, options.GSO)')
    end = raw.index(b'\n\t\t})', start)
    raw = raw[:start]+b'\t\t\treturn routervpnNewLinuxNative(options)'+raw[end:]
    replace(b'\t\terr := netlink.RouteAdd(&route)', b'\t\terr := t.routervpnLinuxAddRoute(route)')
    replace(b'\tfor i, rule := range t.rules() {\n\t\terr := netlink.RuleAdd(rule)', b'\trules := t.rules()\n\tfor i, rule := range rules {\n\t\terr := t.routervpnLinuxAddRule(rule)')
    replace(b'len(t.rules())', b'len(rules)')
    for version in (b'4', b'6'):
        replace(b'err = netlink.AddrAdd(tunLink, addr'+version+b')', b'err = t.routervpnLinuxAddAddress(tunLink, addr'+version+b')')
    address_error = b'if err != nil && !errors.Is(err, unix.EEXIST) {\n\t\t\t\t\treturn E.Cause(err, "add address ", address)'
    if raw.count(address_error) != 2:
        raise ValueError('Pinned Linux address success/refusal boundaries changed')
    raw = raw.replace(address_error, address_error.replace(b' && !errors.Is(err, unix.EEXIST)', b''))
    replace(b'err = netlink.LinkSetUp(tunLink)', b'err = t.routervpnLinuxLinkSetUp(tunLink)')

    replace(b'\t\t_ = t.unsetRoute0(tunLink)\n', b'')
    replace(b'\terr = t.unsetRules()\n\tif err != nil {\n\t\treturn E.Cause(err, "cleanup rules")\n\t}\n', b'')
    replace(b'\t\t_ = t.unsetRules()\n', b'')
    function(b'Close', b'func (t *NativeTun) Close() error {\n\treturn t.routervpnLinuxClose()\n}\n')
    function(b'unsetRoute', b'func (t *NativeTun) unsetRoute() error {\n\treturn t.routervpnLinuxRetireCalls(t.options.RouterVPNNetworkContext, "route")\n}\n')
    function(b'unsetRoute0', b'func (t *NativeTun) unsetRoute0(_ netlink.Link) error {\n\treturn t.unsetRoute()\n}\n')
    function(b'unsetRules', b'func (t *NativeTun) unsetRules() error {\n\treturn t.routervpnLinuxRetireCalls(t.options.RouterVPNNetworkContext, "rule")\n}\n')
    function(b'unsetAddresses', b'')
    replace(b't.setSearchDomainForSystemdResolved()', b't.routervpnLinuxResolverStart(t.options.RouterVPNNetworkContext)')
    function(b'setSearchDomainForSystemdResolved', b'')
    function(b'unsetSearchDomainForSystemdResolved', b'')
    replace(b'\t"os/exec"\n', b'')
    replace(b'\t"github.com/sagernet/sing/common/shell"\n', b'')
    replace(b'\tt.unsetRules()\n\treturn t.setRules()', b'\tif err := t.unsetRules(); err != nil { return err }\n\treturn t.setRules()')
    # Shipping wrappers admit the original caller and descriptor before these
    # unchanged native bodies, then reject late results without discarding the
    # partially mutated reader needed by original Stop.
    for old, new in ((b'Start', b'routervpnLinuxStartOriginal'),
                     (b'UpdateRouteOptions', b'routervpnLinuxUpdateOriginal'),
                     (b'resetRules', b'routervpnLinuxResetRulesOriginal')):
        replace(b'func (t *NativeTun) '+old+b'(', b'func (t *NativeTun) '+new+b'(')
    # No range, regenerated-route, or by-name address deletion remains.
    for forbidden in (b'netlink.RuleDel(', b'netlink.RouteDel(', b'netlink.AddrDel('):
        if forbidden in raw:
            raise ValueError('Unowned Linux native deletion remains: '+forbidden.decode())
    return raw


def dbus_preparer():
    specification = importlib.util.spec_from_file_location('desktop_dbus', ROOT/'deploy/prepare-desktop-dbus.py')
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def verify_kernel_link_module(vendor, go='go', prepare=False):
    dependency = 'github.com/cilium/ebpf'
    version = 'v0.16.0'
    path = Path(vendor)
    for name in ('go.mod', 'go.sum'):
        if (path/name).is_symlink() or not (path/name).is_file():
            raise ValueError('Expected regular native module inputs')
    sums = (path/'go.sum').read_text().splitlines()
    for line in (
        'github.com/cilium/ebpf v0.16.0 h1:+BiEnHL6Z7lXnlGUsXQPPAE7+kenAd4ES8MQ5min0Ok=',
        'github.com/cilium/ebpf v0.16.0/go.mod h1:L7u2Blt2jMM/vLAVgjxluxtBKlz3/GWjB0dMOEngfwE=',
    ):
        if sums.count(line) != 1:
            raise ValueError('Pinned Linux link API checksum changed')
    spec = json.loads(subprocess.check_output([go, 'mod', 'edit', '-json'], cwd=path))
    if any(row['Old']['Path'] == dependency for row in spec.get('Replace') or ()):
        raise ValueError('Unexpected kernel link dependency replacement')
    pins = [r['Version'] for r in spec.get('Require') or () if r['Path'] == dependency]
    if not pins and prepare:
        subprocess.run([go, 'mod', 'edit', '-require='+dependency+'@'+version], cwd=path, check=True)
    elif pins != [version]:
        raise ValueError('Expected pinned kernel link dependency')


def verify_linux_retirement_source(vendor, go='go'):
    vendor = Path(vendor).resolve()
    cache = subprocess.check_output([go, 'env', 'GOMODCACHE'], cwd=vendor, text=True, timeout=30).strip()
    pristine = Path(cache) / (MODULE + '@' + VERSION) / 'tun_linux.go'
    if pristine.is_symlink() or not pristine.is_file():
        raise ValueError('Linux retirement gate lost its checksum-pinned native source')
    expected = network_receipt_patch('tun_linux.go', pristine.read_bytes())
    verify_kernel_link_module(vendor, go)
    native = vendor / 'routervpn-desktop-tun'
    target = native / 'tun_linux.go'
    if native.is_symlink() or target.is_symlink() or not target.is_file() or target.read_bytes() != expected:
        raise ValueError('Linux retirement differs from the complete prepared native lifecycle')
    stack = native / 'stack_system.go'
    system = pristine.with_name('stack_system.go')
    if (system.is_symlink() or not system.is_file() or stack.is_symlink() or not stack.is_file()
            or stack.read_bytes() != system_reader_patch(system.read_bytes())):
        raise ValueError('Native system reader differs from the pinned desktop projection')
    mixed, mixed_source = native / 'stack_mixed.go', pristine.with_name('stack_mixed.go')
    if (mixed_source.is_symlink() or not mixed_source.is_file() or mixed.is_symlink() or not mixed.is_file()
            or mixed.read_bytes() != mixed_reader_patch(mixed_source.read_bytes())):
        raise ValueError('Native mixed reader differs from the pinned desktop projection')
    split, upstream = native / 'tun_offload.go', pristine.with_name('tun_offload.go')
    if (upstream.is_symlink() or not upstream.is_file() or split.is_symlink() or not split.is_file()
            or split.read_bytes() != offload_patch(upstream.read_bytes())):
        raise ValueError('Native segment reader differs from the pinned projection')
    dispatch, upstream = native / 'flow_dispatch.go', pristine.with_name('flow_dispatch.go')
    if (upstream.is_symlink() or not upstream.is_file() or dispatch.is_symlink() or not dispatch.is_file()
            or dispatch.read_bytes() != desktop_flow_patch(upstream.read_bytes())):
        raise ValueError('Native flow dispatcher differs from the pinned desktop projection')
    sessions, upstream = native / 'stack_system_nat.go', pristine.with_name('stack_system_nat.go')
    if (upstream.is_symlink() or not upstream.is_file() or sessions.is_symlink() or not sessions.is_file()
            or sessions.read_bytes() != system_nat_patch(upstream.read_bytes())):
        raise ValueError('Native TCP lifetime differs from the pinned desktop projection')
    mapping, upstream = native / 'flow_nat.go', pristine.with_name('flow_nat.go')
    if (upstream.is_symlink() or not upstream.is_file() or mapping.is_symlink() or not mapping.is_file()
            or mapping.read_bytes() != desktop_nat_patch(upstream.read_bytes())):
        raise ValueError('Native reverse map differs from the pinned desktop projection')
    # The address history is meaningful only with the exact constructor,
    # notification parser and shared receipt codec that produced it.
    for name in ('sing_tun_flow.go.tmpl', 'sing_tun_local_window_linux.go.tmpl', 'sing_tun_kernel_proxy_linux.go.tmpl', 'sing_tun_retirement_linux.go.tmpl', 'sing_tun_retirement_socket_linux.go.tmpl', 'sing_tun_address_retirement_linux.go.tmpl'):
        original = ROOT/'mobile/desktop'/name
        projected = native/('routervpn_'+name.removesuffix('.tmpl'))
        if original.is_symlink() or projected.is_symlink() or not projected.is_file() or projected.read_bytes() != original.read_bytes():
            raise ValueError('Linux partial-address retirement lost its exact prepared closure: '+name)
    original = ROOT/'internal/desktopnetwork/desktop_network_retirement.go'
    projected = native/'routervpn_desktop_network_retirement.go'
    if original.is_symlink() or projected.is_symlink() or not projected.is_file() or projected.read_bytes() != original.read_bytes().replace(b'package desktopnetwork\n', b'package tun\n', 1):
        raise ValueError('Linux partial-address retirement lost its shared receipt codec')
    records = dbus_preparer().verify(vendor, go=go)
    for path in sorted(native.rglob('*')):
        if path.is_symlink():
            raise ValueError('Linux retirement contains a linked native module input')
        if path.is_file():
            records[path.relative_to(vendor).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    records['gate/deploy/prepare-desktop-mtu.py'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return records


def darwin_owned_source(raw):
    raw = darwin_route_conflict_patch(raw)
    patches = [
        (b'type NativeTun struct {', b'type NativeTun struct {\n\troutervpnOwnedIndex int\n\troutervpnDarwinRetirement routerVPNDarwinNativeRetirement'),
        (b'\tnativeTun.readPoller = common.Must1(rawfile.NewPoller(nativeTun.stopFd.ReadFD, tunFd))', b'''\tif options.FileDescriptor == 0 {
\t\tcurrent, err := net.InterfaceByName(options.Name)
\t\tif err != nil {
\t\t\tnativeTun.stopFd.Close()
\t\t\t_ = nativeTun.tunFile.Close()
\t\t\treturn nil, err
\t\t}
\t\tnativeTun.routervpnOwnedIndex = current.Index
\t}
\tnativeTun.readPoller = common.Must1(rawfile.NewPoller(nativeTun.stopFd.ReadFD, tunFd))'''),
        (b'\tdefer flushDNSCache()', b'''\tif t.routervpnOwnedIndex != 0 {
\t\tcurrent, err := net.InterfaceByName(t.options.Name)
\t\tif err != nil || current.Index != t.routervpnOwnedIndex {
\t\t\tt.stopFd.Stop()
\t\t\tcloseErr := t.tunFile.Close()
\t\t\tt.closePollers()
\t\t\tt.stopFd.Close()
\t\t\treturn E.Errors(E.New("native TUN identity retired before cleanup"), closeErr)
\t\t}
\t}
\tdefer flushDNSCache()'''),
    ]
    for before, after in patches:
        if raw.count(before) != 1:
            raise ValueError('Pinned Darwin TUN ownership boundary changed')
        raw = raw.replace(before, after)
    return raw


# Exact pinned inbound after the declared retained/mobile MTU projection,
# before either desktop lifecycle projection. Only those complete states are
# admitted; a partial/duplicate edit must not become a cached-source repair.
INBOUND_MTU_SHA256 = 'abc973fd68bf66800df527237a664fcece120ed9de6a2cba1aa3a5679405044e'
INBOUND_CONTEXT_EDIT = (
    b'tunOptions: tun.Options{',
    b'tunOptions: tun.Options{\n\t\t\tRouterVPNNetworkContext: ctx,\n\t\t\tRouterVPNNetworkLifetime: ctx,',
)
INBOUND_RETIREMENT_EDITS = (
    (b'\t"sync"', b'\t"sync"\n\t"sync/atomic"'),
    (b'type Inbound struct {',
     b'type Inbound struct {\n\troutervpnStandardStartup bool\n\troutervpnRetirementReceipt string\n\troutervpnDarwinNodeChain atomic.Bool\n\troutervpnDarwinRetirement any'),
    (b'\t\tt.tunOptions.Name = tunOptions.Name\n\t\tif err != nil {',
     b'\t\tt.tunOptions.Name = tunOptions.Name\n'
     b'\t\tt.tunIf = tunInterface // retain the actual partial constructor before its error\n'
     b'\t\tif err != nil {'),
    (b'\t\t\t\tt.tunIf = nil\n',
     b'\t\t\t\tif closeError == nil { t.tunIf = nil }\n'),
    (b'\tt.routervpnReady = false\n\treturn common.Close(',
     b'\tt.routervpnReady = false\n'
     b'\tif runtime.GOOS == "linux" && (t.routervpnStandardStartup || t.routervpnRetirementReceipt != "") {\n'
     b'\t\t_, err := t.routervpnDesktopTunRetireLocked(t.tunOptions.RouterVPNNetworkContext)\n'
     b'\t\treturn err\n\t}\n'
     b'\tif t.routervpnDarwinNodeChain.Load() {\n'
     b'\t\towned, ok := any(t).(interface{ routervpnDarwinCloseDefaultLocked() error })\n'
     b'\t\tif !ok { return E.New("Darwin ordered cleanup lost its original component owner") }\n'
     b'\t\treturn owned.routervpnDarwinCloseDefaultLocked()\n\t}\n\treturn common.Close('),
)



def ordered_execution_preparer():
    specification = importlib.util.spec_from_file_location('desktop_ordered_execution', ROOT/'deploy/prepare-node-chain-execution.py')
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def inbound_retirement_patch(raw):
    original = raw
    # The later application/DNS gate owns one exact JudgeFlow insertion. Strip
    # only its canonical complete projection before checking the pinned MTU
    # base, then restore it byte-for-byte; no partial or foreign edit is repaired.
    ordered = None
    if b'RouterVPNNodeChainGated' in raw:
        ordered = ordered_execution_preparer()
        source = raw.decode('utf-8')
        if ordered.tun_source(source) != raw or source.count(ordered.TUN_DISPATCH_AFTER) != 1:
            raise ValueError('Incomplete or changed ordered native TUN dispatch projection')
        raw = source.replace(ordered.TUN_DISPATCH_AFTER, ordered.TUN_DISPATCH_BEFORE, 1).encode()
    marked = any(token in raw for token in (b'routervpnStandardStartup', b'routervpnRetirementReceipt',
                 b'routervpnDesktopTunRetireLocked', b'retain the actual partial constructor'))
    if marked:
        for before, after in reversed(INBOUND_RETIREMENT_EDITS):
            if raw.count(after) != 1:
                raise ValueError('Incomplete or duplicated native inbound retirement projection')
            raw = raw.replace(after, before, 1)
    before, after = INBOUND_CONTEXT_EDIT
    previous_context = b"tunOptions: tun.Options{\n\t\t\tRouterVPNNetworkContext: ctx,"
    upgrading_context = after not in raw and previous_context in raw
    if upgrading_context:
        if raw.count(previous_context) != 1:
            raise ValueError("Duplicated prior bounded native context")
        raw = raw.replace(previous_context, before, 1)
    if after in raw:
        if raw.count(after) != 1:
            raise ValueError('Duplicated native inbound startup context')
        raw = raw.replace(after, before, 1)
    if hashlib.sha256(raw).hexdigest() != INBOUND_MTU_SHA256:
        raise ValueError('Native inbound differs from the complete pinned MTU projection')
    for before, after in (INBOUND_CONTEXT_EDIT, *INBOUND_RETIREMENT_EDITS):
        if raw.count(before) != 1:
            raise ValueError('Pinned native inbound retirement boundary changed')
        raw = raw.replace(before, after, 1)
    if ordered is not None:
        raw = ordered.tun_source(raw.decode('utf-8'))
    if marked and original != raw and not upgrading_context:
        raise ValueError('Modified completed native inbound retirement projection')
    return raw


def tun_archive_sums(source):
    sums = []
    for line in source.splitlines():
        fields = line.split()
        if fields[:2] == [MODULE, VERSION]:
            if len(fields) != 3:
                raise ValueError('Malformed pinned native TUN checksum')
            sums.append(fields[2])
    return sums


def prepare(vendor):
    vendor = vendor.resolve()
    # A completed desktop preparation replaces sing-tun with its owned local
    # module. The original peer's go mod tidy then removes the upstream sum;
    # an explicit download does not retain it in that replacement graph.
    # Authenticate the archive against the immutable core, never an absent sum
    # or an inferred checksum from the downloaded module itself.
    pin = RETAINED.PIN
    actual_pin = subprocess.check_output(
        ['git', '--no-replace-objects', '-C', str(vendor), 'rev-parse', 'HEAD'],
        text=True).strip()
    if actual_pin != pin:
        raise ValueError('Desktop MTU requires the original pinned native core')
    original = subprocess.check_output(
        ['git', '--no-replace-objects', '-C', str(vendor), 'show', pin+':go.sum'],
        text=True)
    expected = tun_archive_sums(original)
    if len(expected) != 1:
        raise ValueError('Pinned native core has no unique TUN archive checksum')
    module = json.loads(subprocess.check_output(['go', 'mod', 'download', '-json', MODULE+'@'+VERSION], cwd=vendor, text=True))
    recorded = tun_archive_sums((vendor/'go.sum').read_text())
    if ((recorded and recorded != expected) or module.get('Path') != MODULE
            or expected != [module.get('Sum')] or module.get('Version') != VERSION):
        raise ValueError('Desktop MTU requires the checksum-pinned native TUN module')
    source = Path(module['Dir']).resolve()
    destination = vendor/'routervpn-desktop-tun'
    if destination.is_symlink():
        raise ValueError('Linked desktop TUN dependency')
    for path in source.rglob('*'):
        if path.is_symlink():
            raise ValueError('Linked native TUN source')
        relative = path.relative_to(source)
        target = destination/relative
        if target.is_symlink() or not target.parent.resolve().is_relative_to(vendor):
            raise ValueError('Prepared native TUN source escaped its checkout')
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                raise ValueError('Linked prepared native TUN source')
            raw = path.read_bytes()
            if relative.as_posix() == 'flow_nat.go':
                raw = desktop_nat_patch(raw)
            elif relative.as_posix() == 'tun_offload.go':
                raw = offload_patch(raw)
            elif relative.as_posix() == 'flow_dispatch.go':
                raw = desktop_flow_patch(raw)
            elif relative.as_posix() == 'stack_gvisor.go':
                raw = RETAINED.gvisor_stack_patch(raw)
            elif relative.as_posix() == 'stack_system_nat.go':
                raw = system_nat_patch(raw)
            elif relative.as_posix() == 'stack_system.go':
                raw = system_reader_patch(raw)
            elif relative.as_posix() == 'stack_mixed.go':
                raw = mixed_reader_patch(raw)
            if relative.as_posix() == 'tun.go':
                before = b'return nil, E.New("no IPv4 server configured and no usable next address in ", o.Inet6Address[0], " for DNS")'
                after = b'return nil, E.New("no IPv4 server configured and no usable next address in ", o.Inet4Address[0], " for DNS")'
                if raw.count(before) != 1:
                    raise ValueError('Pinned IPv4 unusable-DNS error boundary changed')
                raw = raw.replace(before, after, 1)
                for before, after in [(b'import (', b'import (\n\t"context"'),
                                      (b'type Options struct {', b'type Options struct {\n\tRouterVPNNetworkContext context.Context\n\tRouterVPNNetworkLifetime context.Context')]:
                    if raw.count(before) != 1:
                        raise ValueError('Pinned native network context boundary changed')
                    raw = raw.replace(before, after, 1)
            if relative.as_posix() == 'tun_darwin.go':
                raw = darwin_owned_source(raw)
            if relative.as_posix() == 'tun_windows.go':
                before = b'''\tif err != nil {
\t\tif !errors.Is(err, os.ErrExist) {
\t\t\treturn nil, err
\t\t}
\t\tcreateErr := err
\t\tadapter, err = wintun.OpenAdapter(options.Name)
\t\tif err != nil {
\t\t\treturn nil, E.Errors(E.Cause(createErr, "create adapter"), E.Cause(err, "open existing adapter"))
\t\t}
\t}'''
                if raw.count(before) != 1:
                    raise ValueError('Pinned Wintun exclusive creation boundary changed')
                raw = raw.replace(before, b'''\tif err != nil {
\t\t// AI-Board-VPN owns each adapter it creates. A same-name adapter from
\t\t// another process is not an MTU rollback or startup resource.
\t\treturn nil, err
\t}''')
                before = b'''\tsession, err := adapter.StartSession(0x800000)
\tif err != nil {
\t\treturn nil, err
\t}'''
                if raw.count(before) != 1:
                    raise ValueError('Pinned Wintun failed-session cleanup boundary changed')
                raw = raw.replace(before, b'''\tsession, err := adapter.StartSession(0x800000)
\tif err != nil {
\t\t// A failed session still owns the adapter just created above.
\t\t// Close it synchronously before returning the original failure.
\t\t_ = adapter.Close()
\t\treturn nil, err
\t}''')
                # The pinned file uses errors elsewhere; its other ownership
                # and close checks remain byte-for-byte unchanged.
            if target.exists() and not target.stat().st_mode & 0o200:
                target.chmod(0o644)
            target.write_bytes(network_receipt_patch(relative.as_posix(), raw))
    subprocess.run(['go', 'mod', 'edit', '-require=github.com/godbus/dbus/v5@v5.2.2'], cwd=destination, check=True)
    # The wire decoder is identical in the parent and native TUN module. It
    # imports only the standard library and never introduces a module cycle.
    for name in ('desktop_network_receipt.go', 'desktop_network_wire.go', 'desktop_network_darwin_wire.go', 'desktop_network_dump_linux.go', 'desktop_network_retirement.go', 'desktop_network_lock.go'):
        path = ROOT/'internal/desktopnetwork'/name
        raw = path.read_bytes()
        if path.is_symlink() or raw.count(b'package desktopnetwork\n') != 1:
            raise ValueError('Native network receipt source boundary changed')
        target = destination/('routervpn_'+name)
        if target.is_symlink():
            raise ValueError('Linked native network receipt destination')
        target.write_bytes(raw.replace(b'package desktopnetwork\n', b'package tun\n', 1))
    for name in ('resolved_policy.go', 'resolved_protocol.go', 'resolved_local.go', 'resolved_anchor.go', 'resolved_route.go', 'resolved_server_state.go', 'resolved_root_ds.go'):
        path = ROOT/'internal/standardengine'/name
        raw = path.read_bytes()
        if path.is_symlink() or raw.count(b'package standardengine\n') != 1:
            raise ValueError('Native resolved policy source boundary changed')
        target = destination/('routervpn_'+name)
        if target.is_symlink():
            raise ValueError('Linked native resolved policy destination')
        target.write_bytes(raw.replace(b'package standardengine\n', b'package tun\n', 1))
    inbound = vendor/'protocol/tun/inbound.go'
    raw = inbound.read_bytes()
    prepared = inbound_retirement_patch(raw)
    if prepared != raw:
        inbound.write_bytes(prepared)
    for name in ('sing_tun_flow.go.tmpl', 'sing_tun_local_window_linux.go.tmpl', 'sing_tun_kernel_proxy_linux.go.tmpl', 'sing_tun_monitor_context.go.tmpl', 'sing_tun_network.go.tmpl', 'sing_tun_network_linux.go.tmpl', 'sing_tun_network_inventory_linux.go.tmpl', 'sing_tun_retirement_linux.go.tmpl', 'sing_tun_address_retirement_linux.go.tmpl', 'sing_tun_retirement_socket_linux.go.tmpl', 'sing_tun_resolver_linux.go.tmpl', 'sing_tun_resolved_authority_linux.go.tmpl', 'sing_tun_resolved_anchor_linux.go.tmpl', 'sing_tun_resolved_server_state_linux.go.tmpl', 'sing_tun_resolved_root_ds_linux.go.tmpl', 'sing_tun_network_windows.go.tmpl', 'sing_tun_network_darwin.go.tmpl', 'sing_tun_retirement_darwin.go.tmpl'):
        path = ROOT/'mobile/desktop'/name
        if path.is_symlink():
            raise ValueError('Linked native network receipt template')
        target = destination/('routervpn_'+name.removesuffix('.tmpl'))
        if target.is_symlink():
            raise ValueError('Linked native network receipt template destination')
        target.write_bytes(path.read_bytes())
    control = ROOT/'mobile/desktop/sing_tun_darwin_control.go.tmpl'
    raw = control.read_bytes()
    if control.is_symlink() or not raw.startswith(b'//go:build darwin\n\npackage tun\n'):
        raise ValueError('Darwin native TUN control source boundary changed')
    target = destination/'routervpn_control_darwin.go'
    if target.is_symlink():
        raise ValueError('Linked Darwin native TUN control destination')
    target.write_bytes(raw)
    # The pinned core already authenticates this version transitively.
    # Make the Linux link API an explicit import for read-only builds.
    verify_kernel_link_module(vendor, prepare=True)
    subprocess.run(['go', 'mod', 'edit', '-replace='+MODULE+'=./routervpn-desktop-tun'], cwd=vendor, check=True)
    specification = importlib.util.spec_from_file_location('desktop_command_retirement', ROOT/'deploy/prepare-desktop-command-retirement.py')
    command_retirement = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(command_retirement)
    command_retirement.prepare(vendor)
    dbus_preparer().prepare(vendor)
    print('Prepared checksum-pinned desktop TUN with original routing retirement')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vendor', type=Path)
    prepare(parser.parse_args().vendor)
