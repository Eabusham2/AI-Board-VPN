#!/usr/bin/env python3
"""Exercise authenticated packet delivery in a prepared macOS core, without opening network sockets."""
from pathlib import Path
import argparse
import json
import os
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

def verify(core, race):
    core = core.resolve(strict=True)
    policy = runpy.run_path(str(ROOT / 'deploy/mobile_wireguard_stack_policy.py'))
    build = runpy.run_path(str(ROOT / 'deploy/build-native-runtime.py'))
    env = dict(os.environ, GOTOOLCHAIN=build['TOOLCHAIN'], GOWORK='off', GOFLAGS='')
    pin = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=core, text=True).strip()
    if pin != policy['PIN'] or not (core / 'go.mod').is_file():
        raise ValueError('Expected the pinned native application core')
    policy['verify'](core)
    wrapper = core / 'protocol/routervpnamnezia/tun.go'
    if wrapper.is_symlink() or wrapper.read_bytes() != (ROOT / 'mobile/amnezia/tun.go.tmpl').read_bytes():
        raise ValueError('AWG input differs from its released template')
    test = ROOT / 'deploy/verify_receive_coalescing/receive_test.go.src'
    virtual = core / 'transport/wireguard/routervpn_receive_test.go'
    if test.resolve() != test or not test.is_file() or os.path.lexists(virtual):
        raise ValueError('Unexpected receive test inputs')
    with tempfile.TemporaryDirectory(prefix='routervpn-receive-') as tmp:
        overlay = Path(tmp) / 'overlay.json'
        overlay.write_text(json.dumps({'Replace': {str(virtual): str(test)}}), encoding='utf-8')
        args = ['go', 'test', '-mod=readonly', '-overlay', str(overlay), '-count=1',
                '-tags=with_gvisor,with_wireguard', '-run', '^TestRouterVPNJoined', '-timeout=55s']
        if race:
            args.append('-race')
        subprocess.run(args + ['./transport/wireguard', './protocol/routervpnamnezia'],
                       check=True, cwd=core, env=env, timeout=180)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=Path)
    parser.add_argument('--race', action='store_true')
    opt = parser.parse_args()
    verify(opt.core, opt.race)
