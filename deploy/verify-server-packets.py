#!/usr/bin/env python3
"""Run the reply queue tests with the same pinned overlay used for the Linux service."""
import argparse
import json
import os
import platform
import runpy
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SUITES = [
    ('common/uot', 'association', ('TestRouterVPNBurst', 'TestDirectFixedReceiver')),
    ('common/listener', 'window', ('TestSSOutputOwnership', 'TestSSOutputKernel')),
]


def verify(source, race=False, pressure=False):
    if platform.system() != 'Linux':
        raise ValueError('Run the Linux socket tests natively in a private build directory')
    builder = runpy.run_path(str(ROOT / 'build-server-sing-box.py'))
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[platform.machine()]
    env = builder['environment']('linux/' + arch)
    env.update(GOWORK='off', GOPROXY='off')
    if subprocess.check_output(['go', 'env', 'GOVERSION'], env=env, text=True).strip() != builder['TOOLCHAIN']:
        raise ValueError('Test toolchain differs from the pinned server compiler')
    if race:
        env['CGO_ENABLED'] = '1'
    builder['verify_source'](source, env)
    with tempfile.TemporaryDirectory(prefix='routervpn-verify-') as tmp:
        overlay = Path(tmp) / 'owned'
        builder['max_rx_overlay'](source, overlay)
        builder['max_rx_overlay'](source, overlay, verify=True)
        prepared = json.loads((overlay / 'overlay.json').read_text())['Replace']
        for package, name, cases in SUITES:
            target = source / package / 'routervpn_delivery_linux_test.go'
            test = ROOT / 'verify_server_packets' / (name + '_test.go.src')
            if target.exists() or target.is_symlink() or target.resolve() != target:
                raise ValueError('Unexpected test target')
            if not test.is_file() or test.resolve() != test:
                raise ValueError('Invalid server test source')
            files = {**prepared, str(target): str(test)}
            path = Path(tmp) / (name + '.json')
            path.write_text(json.dumps({'Replace': files}))
            command = ['go', 'test', '-v', '-mod=readonly', '-buildvcs=false', '-overlay=' + str(path),
                       '-tags=' + builder['TAGS'], '-ldflags=' + builder['SHARED_LDFLAGS'],
                       '-count=1', '-run=^(' + '|'.join(cases) + ')$', '-timeout=60s']
            if race:
                command.append('-race')
            if pressure and name == 'window':
                # Build as the existing user. Only the explicitly requested
                # private namespace owns a temporary loopback queue.
                if os.geteuid() != 0:
                    raise ValueError('Use a disposable Linux builder with permission to create a private namespace')
                binary = Path(tmp) / 'ss-output.test'
                subprocess.run(['go', 'test', '-c', '-o', binary, '-mod=readonly', '-buildvcs=false',
                                '-overlay=' + str(path), '-tags=' + builder['TAGS'],
                                '-ldflags=' + builder['SHARED_LDFLAGS'], *(['-race'] if race else []),
                                './' + package], env=env, cwd=source, check=True, timeout=400)
                setup = '''set -eu
test "$(stat -Lc %i /proc/self/ns/net)" != "$(stat -Lc %i /proc/1/ns/net)"
test "$(ip -o link show | wc -l)" -eq 1
ip link set lo up
test -z "$(ip route show)"
tc qdisc add dev lo root tbf rate 240mbit burst 32k limit 8m
export ROUTERVPN_PRIVATE_QUEUE_CHECK=isolated-loopback
exec "$@"'''
                subprocess.run(['unshare', '-n', '--', 'sh', '-ec', setup, 'ss-output', binary, '-test.v',
                                '-test.run=^TestSSOutputBackpressure$', '-test.timeout=75s'], env=env, check=True, timeout=90)
            result = subprocess.run([*command, './' + package], env=env, cwd=source, timeout=400,
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            print(result.stdout, end='')
            result.check_returncode()
            if any(result.stdout.count('--- PASS: ' + case + ' (') != 1 for case in cases):
                raise ValueError('Missing or skipped Linux server packet test')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='The prepared sing-box source used by build-server-sing-box.py')
    parser.add_argument('--race', action='store_true')
    parser.add_argument('--pressure', action='store_true', help='Also verify sender pressure inside a disposable Linux network namespace')
    args = parser.parse_args()
    verify(args.source.resolve(), args.race, args.pressure)
