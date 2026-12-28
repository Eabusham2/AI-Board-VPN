#!/usr/bin/env python3
"""Run the queue and lifecycle tests on an already prepared desktop core.

The argument is the pinned sing-box checkout produced by prepare-relay-core.py.
The test files are supplied as Go overlays, leaving the verified checkout
and installed application untouched.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE / 'verify_hysteria2'
CASES = {
    'hysteria2': ('Backlog', 'Budget', 'Cancellation', 'Fragment', 'SingleOverflow', 'PrimarySessions', 'AckBudget', 'MaskBytes'),
    'quic': ('Transport', 'DrainedCredit', 'EarlyRefill', 'MaskedPacket', 'SharedRecovery', 'AckOnlyTraffic', 'PendingSender', 'ProtectedSegments', 'ProtectedReceive', 'ProtectedReceiveWhole', 'ProtectedPathMTU'),
    'primary': ('PrimaryWindows',),
}


def verify(core, race):
    spec = importlib.util.spec_from_file_location('desktop_hysteria_policy', HERE / 'prepare-relay-core.py')
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
    modules = (policy.BURST_QUIC, policy.BURST_HY2)
    env = dict(os.environ, GOWORK='off', GOFLAGS='', GOTOOLCHAIN='local')
    if race:
        env['CGO_ENABLED'] = '1'

    def identity():
        if not policy.HY2.plan(core)[4]:
            raise ValueError('Prepare the complete desktop runtime before checking datagrams')
        policy.HY2.OWNER.verify(core, env=env, modules=modules)
        return policy.digest(), hashlib.sha256((core / 'go.mod').read_bytes()).hexdigest()

    before = identity()
    paths = {
        core / policy.BURST_HY2['copy'] / 'hysteria2': SOURCE / 'delivery_test.go.src',
        core / policy.BURST_QUIC['copy']: SOURCE / 'transport_test.go.src',

    }
    files = {}
    for directory, source in paths.items():
        target = directory / 'routervpn_desktop_delivery_test.go'
        if target.exists() or target.is_symlink() or target.resolve() != target:
            raise ValueError('Unexpected overlay target in the desktop module')
        if not source.is_file() or source.is_symlink() or source.resolve() != source:
            raise ValueError('Missing or linked desktop receive test')
        files[str(target)] = str(source)
    target = core / policy.BURST_HY2['copy'] / 'hysteria2/routervpn_desktop_primary_test.go'
    source = SOURCE / 'primary_test.go.src'
    if target.exists() or target.is_symlink() or target.resolve() != target or not source.is_file() or source.resolve() != source:
        raise ValueError('Unexpected Hysteria2 primary test overlay')
    files[str(target)] = str(source)
    with tempfile.TemporaryDirectory(prefix='routervpn-hy2-check-') as temp:
        overlay = Path(temp) / 'test-entries.json'
        overlay.write_text(json.dumps({'Replace': files}), encoding='utf-8')
        cmd = ['go', 'test', '-mod=readonly', '-overlay=' + str(overlay),
               '-count=1', '-v', '-run=^TestRouterVPNDesktop', '-timeout=30s']
        if race:
            cmd.append('-race')
        cmd.extend([policy.BURST_HY2['module'] + '/hysteria2', policy.BURST_QUIC['module']])
        result = subprocess.run(cmd, cwd=core, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=180)
        print(result.stdout, end='')
        result.check_returncode()
        passed = re.findall(r'^--- PASS: TestRouterVPNDesktop(\w+) ', result.stdout, re.M)
        expected = [name for suite in CASES.values() for name in suite]
        if sorted(passed) != sorted(expected) or '--- SKIP:' in result.stdout:
            raise ValueError('Not all desktop datagram tests ran')
    if identity() != before:
        raise ValueError('Desktop module inputs changed during verification')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=Path)
    parser.add_argument('--race', action='store_true')
    args = parser.parse_args()
    verify(args.core.resolve(), args.race)
