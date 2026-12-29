#!/usr/bin/env python3
"""Run the Linux return-path checks against a prepared desktop core."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SUITES = [
    ('github.com/xtls/xray-core/proxy', '@xray/proxy', ('xray_body',),
     '^TestRouterVPN(DirectBody|PreserveSparse)$', 2),
    ('./protocol/routervpncomposite', 'protocol/routervpncomposite', ('composite',),
     '^TestComposite', 5),
    ('./protocol/routervpnxray', 'protocol/routervpnxray', ('owned_stream',),
     '^TestOwnedTCP', 4),
    ('github.com/mattn/go-runewidth', 'routervpn-display-width', ('width',),
     '^TestRouterVPNWidth$', 1),
    ('github.com/sagernet/sing-tun', 'routervpn-desktop-tun', ('frame', 'tun', 'flow', 'proxy_kernel'),
     '^(TestDesktopAWGReturn|TestIntactReverseMapping|TestDesktopProxyTCP|TestDesktopFlowTranslation|TestDesktopMappedForward|TestDesktopMappedForwardBounds|TestDesktopLocalWriteReadiness|TestDesktopResetAfterFIN|TestDesktopResetLimits|TestDesktopSplitResume|TestDesktopEstablishedReturn|TestDesktopTunnelUploadFeedback|TestDesktopTunnelFeedbackBounds|TestDesktopProxyAfterBurst|TestDesktopSingleReturnAdmission|TestDesktopReturnOwnerChanges|TestDesktopReturnIndexLifetime|TestDesktopAcceptedRequest|TestDesktopIndependentACK|TestDesktopKernelProxyTuple|TestDesktopKernelProxySocket|TestDesktopKernelProxyLifetime|TestDesktopKernelProxyHostIdentity)$', 23),
    ('./protocol/routervpnamnezia', 'protocol/routervpnamnezia', ('loan',),
     '^TestRouterVPNLoan', 11),
    ('./transport/wireguard', 'transport/wireguard', ('port',),
     '^TestDesktopPortReady', 4),
    ('github.com/sagernet/wireguard-go/device', 'routervpn-patched-wireguard/device', ('queue',),
     '^TestRouterVPNReadyReturn', 3),
]


def verify(core, race):
    env = dict(os.environ, GOWORK='off', GOTOOLCHAIN='local', GOFLAGS='')
    if subprocess.check_output(['go', 'env', 'GOOS'], text=True, env=env).strip() != 'linux':
        raise ValueError('Run the prepared core checks on Linux')
    for pkg, directory, names, expression, expected in SUITES:
        if directory == '@xray/proxy':
            pin = json.loads(subprocess.check_output(
                ['go', 'list', '-mod=readonly', '-m', '-json', 'github.com/xtls/xray-core'],
                env=env, cwd=core))['Replace']
            dependency = Path(pin['Dir'])
            if not dependency.is_absolute() or dependency.resolve() != dependency or not (dependency/'proxy/routervpn_stream_reader.go').is_file():
                raise ValueError('Expected the native Xray reader in a prepared checkout')
            directory = dependency/'proxy'
        files = {}
        for name in names:
            source = ROOT / 'deploy/verify_linux_return' / (name + '_test.go.src')
            target = core / directory / ('routervpn_' + name + '_linux_test.go')
            if target.exists() or target.is_symlink() or target.resolve() != target:
                raise ValueError('Unexpected test overlay target')
            if not source.is_file() or source.resolve() != source:
                raise ValueError('Missing or linked Linux test input')
            files[str(target)] = str(source)
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp) / 'tests.json'
            overlay.write_text(json.dumps({'Replace': files}), encoding='utf-8')
            cmd = ['go', 'test', '-v', '-mod=readonly', '-buildvcs=false',
                   '-tags=with_gvisor,with_quic,with_wireguard', '-overlay=' + str(overlay),
                   '-run=' + expression, '-count=1', '-timeout=60s']
            if race:
                cmd.append('-race')
            log = subprocess.check_output(cmd + [pkg], env=env, cwd=core, text=True, timeout=300)
            print(log, end='')
            if len(re.findall(r'^--- PASS: ', log, re.M)) != expected or '--- SKIP:' in log:
                raise ValueError('Missing Linux forwarding tests')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=Path)
    parser.add_argument('--race', action='store_true')
    args = parser.parse_args()
    verify(args.core.resolve(), args.race)
