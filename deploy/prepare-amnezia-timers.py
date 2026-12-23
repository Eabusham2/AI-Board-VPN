#!/usr/bin/env python3
"""Correct the pinned AWG timer lock and preserve received UDP control data.

The upstream expiry callback cleared duration after unlocking, racing Mod and
Del during a failed handshake or shutdown. Move only that clear into the same
critical section. Keep callback execution and DelSync's joined lifetime intact.
The original GRO splitter must also retain each datagram's ancillary data so a
wildcard peer replies from the actual address on which it received the packet.
Worker-local S4 padding and atomic packet-size observations use the same logic
as the server. The private copy reverses the edits to verify the complete original
Go h1 checksum. Neither the module cache nor unrelated replacements are changed.
"""
from pathlib import Path, PurePosixPath
import base64
import hashlib
import json
import re
import stat
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
CORE = '1ac1a339cb1223e9c70eae14c44411c75033c02d'
MODULE = 'github.com/amnezia-vpn/amneziawg-go/v3'
VERSION = 'v3.1.20260814'
SUM = 'h1:l2AhBD+sFycU8Im81n/bZORMxW7fWtlZJEuJ4Hh0+z0='
COPY = 'routervpn-patched-amnezia'
PREFIX = MODULE + '@' + VERSION + '/'
# Shared with the separately pinned server. Only the data packet prefix
# uses this buffer. Handshakes, keys, random trailers and nonces are untouched.
SEND_SETUP_OLD = b'func (device *Device) RoutineEncryption(id int) {\n\tvar nonce [chacha20poly1305.NonceSize]byte\n'
SEND_SETUP_NEW = SEND_SETUP_OLD + b'''
\t// Each worker consumes independent bytes from the OS CSPRNG in batches.
\t// S4 remains unchanged on the wire, including when updated at runtime.
\tvar paddingRandom [4096]byte
\tpaddingRandomOffset := len(paddingRandom)
'''
SEND_FILL_OLD = b'\t\t\t// fill crypto padding\n\t\t\tcrypt := elem.buffer[:elem.padding]\n\t\t\trand.Read(crypt)\n'
SEND_FILL_NEW = b'''\t\t\t// fill crypto padding
\t\t\tcrypt := elem.buffer[:elem.padding]
\t\t\tif len(crypt) > len(paddingRandom) {
\t\t\t\trand.Read(crypt)
\t\t\t} else {
\t\t\t\tif paddingRandomOffset+len(crypt) > len(paddingRandom) {
\t\t\t\t\trand.Read(paddingRandom[:])
\t\t\t\t\tpaddingRandomOffset = 0
\t\t\t\t}
\t\t\t\tpaddingRandomOffset += copy(crypt, paddingRandom[paddingRandomOffset:])
\t\t\t}
'''

WINDOW = b'''func (peer *Peer) SetEndpointFromPacket(endpoint conn.Endpoint) {'''
OBSERVE = b'''func (peer *Peer) observeUDPWindow(size uint32) {
	for prev := peer.udpWindow.Load(); size > prev; prev = peer.udpWindow.Load() {
		if peer.udpWindow.CompareAndSwap(prev, size) {
			return
		}
	}
}

''' + WINDOW


def window_edit(peer):
    return (b'\t\t\tif ' + peer + b'.udpWindow.Load() < udpWindow {\n\t\t\t\t' +
            peer + b'.udpWindow.Store(udpWindow)\n\t\t\t}',
            b'\t\t\t' + peer + b'.observeUDPWindow(udpWindow)')


# The Linux return adapter opts in per attached owner. Other devices
# keep exactly one original container per write.
RECEIVE_BEGIN = b'''	bufs := make([][]byte, 0, maxBatchSize)

	for elemsContainer := range peer.queue.inbound.c {
		if elemsContainer == nil {
			return
		}
		elemsContainer.Lock()
'''
PREVIOUS_RECEIVE_GROUP = b'''	// Only an explicitly capable native TUN can accept a wider write.
	sink, _ := device.tun.device.(interface{ RouterVPNReadyReturnLimit() int })
	bufs := make([][]byte, 0, maxBatchSize)
	var slots [8]*QueueInboundElementsContainer
	var carry *QueueInboundElementsContainer
	for {
		first := carry
		carry = nil
		if first == nil {
			first = <-peer.queue.inbound.c
		}
		if first == nil {
			return
		}
		first.Lock()
		limit := 1
		if sink != nil {
			limit = min(len(slots), sink.RouterVPNReadyReturnLimit())
		}
		n, pending, end := routerVPNReadyReceive(first, peer.queue.inbound.c, limit, &slots)
		carry = pending
		for _, elemsContainer := range slots[:n] {
			bufs = peer.routerVPNAppendInbound(bufs, elemsContainer)
		}
		if len(bufs) > 0 {
			_, err := device.tun.device.Write(bufs, MessageTransportOffsetContent)
			if err != nil && !device.isClosed() {
				device.log.Errorf("Failed to write packets to TUN device: %v", err)
			}
		}
		clear(bufs)
		bufs = bufs[:0]
		for j, elemsContainer := range slots[:n] {
			for _, elem := range elemsContainer.elems {
				device.PutMessageBuffer(elem.buffer)
				device.PutInboundElement(elem)
			}
			device.PutInboundElementsContainer(elemsContainer)
			slots[j] = nil
		}
		if end {
			return
		}
	}
}

// Take only containers whose decryption has already finished. A busy or
// non-fitting head is held for the next cycle, never skipped or reordered.
// The caller owns first, including its completion lock.
func routerVPNReadyReceive(first *QueueInboundElementsContainer, q <-chan *QueueInboundElementsContainer, limit int, slots *[8]*QueueInboundElementsContainer) (count int, carry *QueueInboundElementsContainer, end bool) {
	slots[0] = first
	count = 1
	left := limit - len(first.elems)
	for count < len(slots) && left > 0 {
		select {
		case next := <-q:
			if next == nil {
				return count, nil, true
			}
			if !next.TryLock() {
				return count, next, false
			}
			if len(next.elems) > left {
				next.Unlock()
				return count, next, false
			}
			slots[count] = next
			count++
			left -= len(next.elems)
		default:
			return count, nil, false
		}
	}
	return count, nil, false
}

// Authentication, replay accounting and timers remain per original container.
func (peer *Peer) routerVPNAppendInbound(bufs [][]byte, elemsContainer *QueueInboundElementsContainer) [][]byte {
	device := peer.device
'''
# Keep the same eight non-blocking completion slots. Four records can
# arrive in each. The protected Linux owner supplies the packet bound.
RECEIVE_GROUP = PREVIOUS_RECEIVE_GROUP.replace(
    b'limit = min(len(slots), sink.RouterVPNReadyReturnLimit())',
    b'limit = min(32, sink.RouterVPNReadyReturnLimit())',
)
RECEIVE_END = b'''		if len(bufs) > 0 {
			_, err := device.tun.device.Write(bufs, MessageTransportOffsetContent)
			if err != nil && !device.isClosed() {
				device.log.Errorf("Failed to write packets to TUN device: %v", err)
			}
		}
		for _, elem := range elemsContainer.elems {
			device.PutMessageBuffer(elem.buffer)
			device.PutInboundElement(elem)
		}
		bufs = bufs[:0]
		device.PutInboundElementsContainer(elemsContainer)
	}'''


SAME_PATH = b'''// On a wildcard socket each datagram may have a new wrapper. Keep the
// learned window only on the same remote, local address and interface.
func sameUDPPath(previous, current conn.Endpoint) bool {
	a, aOK := previous.(*conn.StdNetEndpoint)
	b, bOK := current.(*conn.StdNetEndpoint)
	if aOK && bOK && a != nil && b != nil {
		return a.AddrPort == b.AddrPort && a.SrcIP() == b.SrcIP() && a.SrcIfidx() == b.SrcIfidx()
	}
	return previous == current
}

''' + OBSERVE

WORKERS = {
    'device/send.go': ('4a303d261e3cb142f7b6f2123c0610af3cc74c1f', (
        (SEND_SETUP_OLD, SEND_SETUP_NEW), (SEND_FILL_OLD, SEND_FILL_NEW), window_edit(b'elem.peer'),
    )),
    'device/receive.go': ('ec29b1a2501ce08263e42b538d2e485cb3a2d4ff', (
        window_edit(b'peer'), (RECEIVE_BEGIN, RECEIVE_GROUP), (RECEIVE_END, b'\treturn bufs'),
    )),
    'device/peer.go': ('2bcb16c33f379f5d2ab47f461eba2a42aa68ead6', (
        (WINDOW, SAME_PATH),
        (b'if peer.endpoint.val != endpoint {', b'if !sameUDPPath(peer.endpoint.val, endpoint) {'),
    )),
}


def worker_source(relative, data, *, reverse=False, previous=False, previous_group=False):
    blob, changes = WORKERS[relative]
    if previous_group and relative == 'device/receive.go':
        changes = (changes[0], (RECEIVE_BEGIN, PREVIOUS_RECEIVE_GROUP), changes[2])
    if previous and relative == 'device/receive.go':
        changes = changes[:1]
    if previous and relative == 'device/peer.go':
        changes = ((WINDOW, OBSERVE),)
    if not reverse and git_blob(data) != blob:
        raise ValueError('Pinned AWG packet worker changed: ' + relative)
    for old, new in (reversed(changes) if reverse else changes):
        before, after = (new, old) if reverse else (old, new)
        if data.count(before) != 1:
            raise ValueError('AWG packet worker boundary changed: ' + relative)
        data = data.replace(before, after, 1)
    if reverse and git_blob(data) != blob:
        raise ValueError('Unexpected changes to AWG packet worker: ' + relative)
    return data


TIMER = 'device/timers.go'
BLOB = '4a5499db8ec734dfa421ac1b892782e33ae6ac3a'
OLD = b'\t\tduration := timer.duration\n\t\ttimer.modifyingLock.Unlock()\n\t\ttimer.duration = 0\n'
NEW = b'\t\tduration := timer.duration\n\t\ttimer.duration = 0\n\t\ttimer.modifyingLock.Unlock()\n'
BIND = 'conn/bind_std.go'
BIND_BLOB = '6908ba8986864ad454856795453d42a6d4861732'
BIND_OLD = b'\t\t\tmsgs[n].N = copied\n\t\t\tmsgs[n].Addr = msg.Addr\n'
BIND_NEW = BIND_OLD + b'''\t\t\t// Each split datagram retains the original receive control data.
\t\t\t// append handles an overlapping destination and grows a short OOB buffer.
\t\t\tmsgs[n].OOB = append(msgs[n].OOB[:0], msg.OOB[:msg.NN]...)
\t\t\tmsgs[n].NN = msg.NN
'''
TEST = 'device/routervpn_timers_test.go'
TEMPLATE = ROOT / 'mobile/amneziatimers/timers_test.go.tmpl'
MAX_BYTES = 32 * 1024 * 1024
MAX_FILES = 5000


def inputs():
    return [Path(__file__).resolve(), TEMPLATE, GSO]


def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


INITIAL_READY = b"""
func (peer *Peer) RouterVPNFirstHandshakeReady() bool {
	return peer.lastHandshakeNano.Load() != 0
}
"""


def patch(data):
    if git_blob(data) != BLOB or data.count(OLD) != 1 or NEW in data:
        raise ValueError('Pinned AWG timer lock boundary changed')
    return data.replace(OLD, NEW, 1) + INITIAL_READY


def original(data, *, prior_timer=False):
    if not prior_timer:
        if not data.endswith(INITIAL_READY):
            raise ValueError('Unexpected native AWG handshake observation')
        data = data[:-len(INITIAL_READY)]
    if data.count(NEW) != 1 or OLD in data:
        raise ValueError('Prepared AWG timer lock boundary differs')
    restored = data.replace(NEW, OLD, 1)
    if git_blob(restored) != BLOB:
        raise ValueError('Prepared AWG timer contains unrelated changes')
    return restored


def patch_bind(data):
    if git_blob(data) != BIND_BLOB or data.count(BIND_OLD) != 1 or BIND_NEW in data:
        raise ValueError('Pinned AWG receive control boundary changed')
    return data.replace(BIND_OLD, BIND_NEW, 1)


def original_bind(data):
    if data.count(BIND_NEW) != 1:
        raise ValueError('Prepared AWG receive control boundary differs')
    restored = data.replace(BIND_NEW, BIND_OLD, 1)
    if git_blob(restored) != BIND_BLOB:
        raise ValueError('Prepared AWG receive control contains unrelated changes')
    return restored


# Native clients use the same verified scatter/gather and unsent-tail
# fallback as the board. The server applies its own copy in its Dockerfile.
GSO = ROOT / 'server/wireguard/gso-scatter-gather.patch'
GSO_SHA = '80c48b86a022ec7e08ffc2a01d5ef6a1c8676bfe43a274dc2c1720bbc7dcee4a'
BIND_TEST = 'conn/bind_std_test.go'
BIND_TEST_BLOB = '34a3c9acfb37090a485d5f0384a76923c574dbec'


def native_vectors(relative, data, *, reverse=False):
    raw = GSO.read_bytes()
    if GSO.is_symlink() or hashlib.sha256(raw).hexdigest() != GSO_SHA:
        raise ValueError('Unverified AWG scatter/gather patch')
    name = relative.encode()
    header = b'--- a/' + name + b'\n+++ b/' + name + b'\n'
    if relative not in (BIND, BIND_TEST) or raw.count(header) != 1:
        raise ValueError('Unknown native AWG vector source')
    body = raw.split(header, 1)[1].split(b'--- a/', 1)[0]
    edits = []
    for hunk in re.split(rb'^@@ [^\n]*@@[^\n]*\n', body, flags=re.M)[1:]:
        lines = hunk.splitlines(keepends=True)
        edits.append(tuple(b''.join(line[1:] for line in lines if line[:1] in prefix)
                           for prefix in (b' -', b' +')))
    if relative == BIND:
        edits.extend((
            (b'\t\tcopy(ua.IP, as16[:])\n\t\tua.IP = ua.IP[:16]',
             b'\t\tua.IP = ua.IP[:16]\n\t\tcopy(ua.IP, as16[:])'),
            (b'func (s *StdNetBind) putMessages(msgs *[]ipv6.Message) {\n\tfor i := range *msgs {',
             b'func (s *StdNetBind) putMessages(msgs *[]ipv6.Message, used int) {\n\tfor i := range (*msgs)[:used] {'),
            (b'defer s.putMessages(msgs)\n\tua :=', b'defer s.putMessages(msgs, len(bufs))\n\tua :='),
            (b'defer s.putMessages(msgs)\n\tvar numMsgs', b'defer s.putMessages(msgs, len(*msgs))\n\tvar numMsgs'),
        ))
    for old, new in (reversed(edits) if reverse else edits):
        before, after = (new, old) if reverse else (old, new)
        if data.count(before) != 1:
            raise ValueError('Unexpected native AWG vector boundary in ' + relative + ': ' + repr(before[:55]))
        data = data.replace(before, after, 1)
    return data


def h1(rows):
    summary = ''.join(digest + '  ' + name + '\n' for name, digest in sorted(rows))
    return 'h1:' + base64.b64encode(hashlib.sha256(summary.encode()).digest()).decode()


def test_source():
    if TEMPLATE.is_symlink() or not TEMPLATE.is_file() or not 0 < TEMPLATE.stat().st_size < 256 * 1024:
        raise ValueError('AWG timer regression source is missing or unowned')
    return TEMPLATE.read_bytes()


def safe_relative(relative):
    parts = PurePosixPath(relative)
    return (bool(relative) and str(parts) == relative and not parts.is_absolute() and
            '..' not in parts.parts and not any(c in relative for c in ('\\', ':', '\n', '\r')))


def verify_tree(directory, *, allow_previous=False, _legacy=False, _prior_timer=False, _previous_group=False):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('Prepared AWG timers must belong to a private directory')
    rows, total, count, tested = [], 0, 0, False
    previous = set()
    if allow_previous:
        try:
            return verify_tree(directory)
        except ValueError:
            # Only a complete previous projection can be upgraded. Restore
            # the pinned input of every affected file before replacing any.
            for variant in ({'_previous_group': True}, {'_prior_timer': True},
                            {'_prior_timer': True, '_previous_group': True}):
                try:
                    return verify_tree(directory, **variant)
                except ValueError:
                    pass
            return verify_tree(directory, _legacy=True, _prior_timer=True)
    upgrade = {}
    expected_test = test_source()
    for path in sorted(directory.rglob('*')):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError('Prepared AWG module contains a linked or special entry')
        if path.is_dir():
            continue
        relative = path.relative_to(directory).as_posix()
        info = path.stat()
        total += info.st_size
        count += 1
        if not safe_relative(relative) or info.st_nlink != 1 or total > MAX_BYTES or count > MAX_FILES:
            raise ValueError('Prepared AWG module lost its owned source bounds')
        data = path.read_bytes()
        if relative == TEST:
            if data != expected_test:
                raise ValueError('Prepared AWG timer regression differs from its captured source')
            tested = True
            continue
        if relative == TIMER:
            data = original(data, prior_timer=_prior_timer)
            if _prior_timer:
                upgrade[TIMER] = data
        elif relative in (BIND, BIND_TEST):
            if not _legacy:
                data = native_vectors(relative, data, reverse=True)
            if relative == BIND:
                data = original_bind(data)
            elif git_blob(data) != BIND_TEST_BLOB:
                raise ValueError('Unexpected AWG vector test source')
        elif relative in WORKERS:
            if _legacy and git_blob(data) == WORKERS[relative][0]:
                previous.add(relative)
            else:
                data = worker_source(relative, data, reverse=True, previous=_legacy, previous_group=_previous_group)
                if _previous_group and relative == 'device/receive.go':
                    upgrade[relative] = data
        if _legacy and (relative in WORKERS or relative in (BIND, BIND_TEST)):
            upgrade[relative] = data
        rows.append((PREFIX + relative, hashlib.sha256(data).hexdigest()))
    if not tested or h1(rows) != SUM:
        raise ValueError('Prepared AWG module differs from its exact pinned corrections')
    if previous and previous != set(WORKERS):
        raise ValueError('Partially upgraded AWG workers')
    return upgrade


def project_native(relative, data):
    if relative == TIMER:
        return patch(data)
    if relative in WORKERS:
        return worker_source(relative, data)
    if relative == BIND:
        return native_vectors(relative, patch_bind(data))
    if relative == BIND_TEST:
        if git_blob(data) != BIND_TEST_BLOB:
            raise ValueError('Unexpected AWG vector test source')
        return native_vectors(relative, data)
    return data


def extract_verified(archive, target):
    if target.is_symlink() or not target.is_dir() or any(target.iterdir()):
        raise ValueError('AWG timer extraction requires an empty owned staging directory')
    expected_test = test_source()
    rows, total, seen = [], 0, set()
    with zipfile.ZipFile(archive) as source:
        entries = source.infolist()
        if not entries or len(entries) >= MAX_FILES:
            raise ValueError('Invalid AWG module archive size')
        for entry in entries:
            name = entry.filename
            if not name.startswith(PREFIX):
                raise ValueError('AWG archive has a foreign module identity')
            relative = name[len(PREFIX):]
            mode = stat.S_IFMT(entry.external_attr >> 16)
            if (not safe_relative(relative) or entry.is_dir() or mode not in (0, stat.S_IFREG) or
                    relative in seen or relative == TEST):
                raise ValueError('Unsafe or duplicate AWG module archive member')
            seen.add(relative)
            total += entry.file_size
            if total + len(expected_test) > MAX_BYTES or entry.file_size > MAX_BYTES:
                raise ValueError('AWG module archive exceeds source bounds')
            data = source.read(entry)
            rows.append((name, hashlib.sha256(data).hexdigest()))
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            with destination.open('xb') as output:
                data = project_native(relative, data)
                output.write(data)
        if h1(rows) != SUM:
            raise ValueError('Downloaded AWG archive does not match the pinned h1 checksum')
    with (target / TEST).open('xb') as output:
        output.write(expected_test)
    verify_tree(target)


def module_plan(vendor, go='go', *, env=None, required=False):
    plan = json.loads(subprocess.check_output([go, 'mod', 'edit', '-json'], cwd=vendor, env=env, text=True))
    requirements = [row for row in plan.get('Require', []) if row['Path'] == MODULE]
    if len(requirements) != 1 or requirements[0]['Version'] != VERSION:
        raise ValueError('AWG timer correction requires the exact original dependency version')
    replacements = [row for row in plan.get('Replace', []) or [] if row['Old']['Path'] == MODULE]
    expected = [{'Old': {'Path': MODULE, 'Version': VERSION}, 'New': {'Path': './' + COPY}}]
    if (required or replacements) and replacements != expected:
        raise ValueError('Refusing an unrelated or missing AWG timer replacement')


def prepare(vendor, go='go', *, env=None):
    if vendor.is_symlink():
        raise ValueError('AWG timer preparation refuses a linked native core')
    vendor = vendor.resolve()
    if subprocess.check_output(['git', '-C', str(vendor), 'rev-parse', 'HEAD'], text=True).strip() != CORE:
        raise ValueError('AWG timer preparation requires the exact disposable native core')
    module_plan(vendor, go, env=env)
    target = vendor / COPY
    if target.exists() or target.is_symlink():
        # Upgrade only an intact previous copy in this disposable core. All
        # digests and ownership checks run before the first file is replaced.
        previous = verify_tree(target, allow_previous=True)
        if previous:
            with tempfile.TemporaryDirectory(prefix='.routervpn-worker-', dir=vendor) as temporary:
                for name, original_data in previous.items():
                    staged = Path(temporary) / Path(name).name
                    staged.write_bytes(project_native(name, original_data))
                for name in previous:
                    (Path(temporary) / Path(name).name).replace(target / name)
            verify_tree(target)
    else:
        info = json.loads(subprocess.check_output(
            [go, 'mod', 'download', '-json', MODULE + '@' + VERSION], cwd=vendor, env=env, text=True))
        if info.get('Path') != MODULE or info.get('Version') != VERSION or info.get('Sum') != SUM or info.get('Error'):
            raise ValueError('AWG download metadata differs from the pinned original module')
        with tempfile.TemporaryDirectory(prefix='.routervpn-amnezia-timers-', dir=vendor) as temporary:
            staged = Path(temporary) / 'module'
            staged.mkdir()
            extract_verified(Path(info['Zip']), staged)
            staged.rename(target)
    subprocess.run([go, 'mod', 'edit', '-replace=' + MODULE + '@' + VERSION + '=./' + COPY], cwd=vendor, env=env, check=True)
    print('Prepared checksum-verified AWG timers, UDP control, S4 worker batches and packet windows:', VERSION)


def verify(vendor, go='go', *, env=None):
    if vendor.is_symlink():
        raise ValueError('AWG timer verification refuses a linked native core')
    vendor = vendor.resolve()
    module_plan(vendor, go, env=env, required=True)
    info = json.loads(subprocess.check_output([go, 'list', '-m', '-mod=readonly', '-json', MODULE], cwd=vendor, env=env, text=True))
    replacement = info.get('Replace') or {}
    target = vendor / COPY
    if (info.get('Path') != MODULE or info.get('Version') != VERSION or info.get('Error') or
            replacement.get('Path') != './' + COPY or replacement.get('Version') or
            not info.get('Dir') or Path(info['Dir']).resolve() != target or
            not replacement.get('Dir') or Path(replacement['Dir']).resolve() != target):
        raise ValueError('Native core lost its exact selected private AWG timer copy')
    verify_tree(target)
    return target
