#!/usr/bin/env python3
"""Exercise queue pressure, batch admission and shutdown on a prepared native AWG core.

Pass the sing-box checkout produced by prepare-mobile-amnezia.py. The Go overlay
adds just the test file. No enrollment, network traffic or installed app is used.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'mobile/amnezia'
TEST = HERE / 'verify_awg_output/queue_test.go.src'
EXPECTED = ['Cancel', 'CloseRace', 'Prefix', 'Validation']


def check_sources(directory):
    for name in ('tun', 'bind', 'endpoint', 'pq'):
        template = SOURCE / (name + '.go.tmpl')
        source = directory / (name + '.go')
        if source.resolve() != source or source.read_bytes() != template.read_bytes():
            raise ValueError('Prepare the current native AWG source before testing ' + name)


def verify(core, race):
    directory = core / 'protocol/routervpnamnezia'
    target = directory / 'routervpn_pressure_test.go'
    if target.resolve() != target or target.exists() or target.is_symlink():
        raise ValueError('Unexpected AWG overlay destination')
    if not TEST.is_file() or TEST.resolve() != TEST:
        raise ValueError('Missing or linked AWG pressure test')
    check_sources(directory)
    env = dict(os.environ, GOWORK='off', GOFLAGS='', GOTOOLCHAIN='local')
    with tempfile.TemporaryDirectory(prefix='routervpn-awg-output-') as tmp:
        overlay = Path(tmp) / 'pressure.json'
        overlay.write_text(json.dumps({'Replace': {str(target): str(TEST)}}), encoding='utf-8')
        cmd = ['go', 'test', '-mod=readonly', '-buildvcs=false', '-overlay=' + str(overlay),
               '-tags=with_gvisor,with_wireguard,with_quic', '-count=1', '-v',
               '-run=^TestRouterVPNQueue', '-timeout=30s']
        if race:
            env['CGO_ENABLED'] = '1'
            cmd.append('-race')
        cmd.append('./protocol/routervpnamnezia')
        result = subprocess.run(cmd, cwd=core, env=env, text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=240)
        print(result.stdout, end='')
        result.check_returncode()
        passed = re.findall(r'^--- PASS: TestRouterVPNQueue(\w+) ', result.stdout, re.M)
        if sorted(passed) != EXPECTED or '--- SKIP:' in result.stdout:
            raise ValueError('Incomplete AWG queue tests')
    check_sources(directory)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=Path)
    parser.add_argument('--race', action='store_true')
    args = parser.parse_args()
    verify(args.core.resolve(), args.race)
