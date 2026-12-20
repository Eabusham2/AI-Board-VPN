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


WORKERS = {
    'device/send.go': ('4a303d261e3cb142f7b6f2123c0610af3cc74c1f', (
        (SEND_SETUP_OLD, SEND_SETUP_NEW), (SEND_FILL_OLD, SEND_FILL_NEW), window_edit(b'elem.peer'),
    )),
    'device/receive.go': ('ec29b1a2501ce08263e42b538d2e485cb3a2d4ff', (window_edit(b'peer'),)),
    'device/peer.go': ('2bcb16c33f379f5d2ab47f461eba2a42aa68ead6', ((WINDOW, OBSERVE),)),
}


def worker_source(relative, data, *, reverse=False):
    blob, changes = WORKERS[relative]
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
    return [Path(__file__).resolve(), TEMPLATE]


def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def patch(data):
    if git_blob(data) != BLOB or data.count(OLD) != 1 or NEW in data:
        raise ValueError('Pinned AWG timer lock boundary changed')
    return data.replace(OLD, NEW, 1)


def original(data):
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


def verify_tree(directory, *, allow_previous=False):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('Prepared AWG timers must belong to a private directory')
    rows, total, count, tested = [], 0, 0, False
    previous = set()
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
            data = original(data)
        elif relative == BIND:
            data = original_bind(data)
        elif relative in WORKERS:
            if allow_previous and git_blob(data) == WORKERS[relative][0]:
                previous.add(relative)
            else:
                data = worker_source(relative, data, reverse=True)
        rows.append((PREFIX + relative, hashlib.sha256(data).hexdigest()))
    if not tested or h1(rows) != SUM:
        raise ValueError('Prepared AWG module differs from its exact pinned corrections')
    if previous and previous != set(WORKERS):
        raise ValueError('Partially upgraded AWG workers')
    return bool(previous)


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
                if relative == TIMER:
                    data = patch(data)
                elif relative == BIND:
                    data = patch_bind(data)
                elif relative in WORKERS:
                    data = worker_source(relative, data)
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
        if verify_tree(target, allow_previous=True):
            with tempfile.TemporaryDirectory(prefix='.routervpn-worker-', dir=vendor) as temporary:
                for name in WORKERS:
                    staged = Path(temporary) / Path(name).name
                    staged.write_bytes(worker_source(name, (target / name).read_bytes()))
                for name in WORKERS:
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
