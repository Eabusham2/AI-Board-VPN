#!/usr/bin/env python3
"""Build the tested authenticated AES+XOR outbound into the pinned mobile core."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
_spec=importlib.util.spec_from_file_location('ss_stream_policy',ROOT/'deploy/mobile_shadowsocks_stream_policy.py')
STREAM=importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(STREAM)

def inputs():
    return (STREAM.inputs() + [Path(__file__).resolve(), ROOT/'go.mod', ROOT/'go.sum',
            ROOT/"deploy/prepare-mobile-buffers.py", ROOT/"deploy/prepare-sing-packet-concurrency.py",
            ROOT/"deploy/mobile_udp_socket_policy.py"] + sorted((ROOT/'internal/startwhitening').glob('*.go'))
            + sorted((ROOT/'internal/directaes').glob('*.go')) + sorted((ROOT/'mobile/startwhitening').glob('*.tmpl')))

def digest():
    h=hashlib.sha256()
    for p in inputs(): h.update(str(p.relative_to(ROOT)).encode()+b'\0'+p.read_bytes())
    return h.hexdigest()

PIN = '1ac1a339cb1223e9c70eae14c44411c75033c02d'

def checkout(vendor):
    if subprocess.check_output(['git','-C',str(vendor),'rev-parse','HEAD'],text=True).strip()!=PIN:
        raise ValueError('native whitening requires the exact pinned mobile core')
    if not (vendor/'go.mod').read_text().startswith('module github.com/sagernet/sing-box\n'):
        raise ValueError('expected the verified disposable native sing-box module')

def replace_once(text,old,new):
    if text.count(old)!=1: raise ValueError('native whitening registration boundary changed')
    if new in text:
        if text.count(new)!=1 or [line.strip() for line in text.splitlines()].count(new[len(old):].strip())!=1: raise ValueError('duplicate native whitening registration')
        return text
    extra=new[len(old):].strip()
    if extra in text: raise ValueError('native whitening registration moved or differs')
    return text.replace(old,new,1)

def direct_aes(vendor):
    """Add only missing DTLS module pins. Retain the core's own x/crypto version."""
    module, sums = vendor/'go.mod', vendor/'go.sum'
    text, hashes = module.read_text(), sums.read_text()
    root_sums = (ROOT/'go.sum').read_text().splitlines()
    # DTLS v4 raises the core's existing test dependency through Go module
    # selection. Record that change here so read-only native builds agree.
    old = 'github.com/stretchr/testify v1.12.0'
    new = 'github.com/stretchr/testify v1.12.1'
    if text.count(old) == 1 and new not in text:
        text = text.replace(old, new, 1)
    if old in text or text.count(new) != 1:
        raise ValueError('Unexpected native testify dependency')
    root_sums += [new + ' h1:EuwCh5fleGS7H32xRwO3wRGT7DxrDhLAT6FF8MpWDWE=',
                  new + '/go.mod h1:MDEgiDPPsNp5cuIrHPPCyornHKgEVbtFUmoNlxoYthg=']
    required = {'github.com/pion/dtls/v4': 'v4.0.3', 'github.com/pion/transport/v5': 'v5.1.6',
                'github.com/pion/logging': 'v0.2.4', 'github.com/stretchr/testify': 'v1.12.1'}
    if 'github.com/pion/transport/v4 v4.1.0' not in text:
        if text.count('github.com/pion/transport/v4 v4.0.2') != 1:
            raise ValueError('Unexpected transport v4 dependency')
        text = text.replace('github.com/pion/transport/v4 v4.0.2','github.com/pion/transport/v4 v4.1.0')
    required.update({'github.com/pion/randutil': 'v0.1.0', 'github.com/pion/rtcp': 'v1.2.17', 'github.com/pion/rtp': 'v1.10.5', 'github.com/pion/srtp/v3': 'v3.0.13', 'github.com/pion/transport/v4': 'v4.1.0'})
    for name, version in required.items():
        present = re.findall(r'(?m)^[ \t]*(?:require[ \t]+)?' + re.escape(name) + r'[ \t]+(v\S+)', text)
        if present and present != [version]:
            raise ValueError('Conflicting direct AES dependency: ' + name)
        if re.search(r'(?m)^[ \t]*(?:replace[ \t]+)?' + re.escape(name) + r'[ \t]+[^\n]*=>', text):
            raise ValueError('Unexpected direct AES module replacement: ' + name)
        if not present:
            text = text.rstrip() + '\n\nrequire ' + name + ' ' + version + '\n'
        for suffix in ('', '/go.mod'):
            prefix = name + ' ' + version + suffix + ' '
            locked = [line for line in root_sums if line.startswith(prefix)]
            found = [line for line in hashes.splitlines() if line.startswith(prefix)]
            if len(locked) != 1 or found and found != locked:
                raise ValueError('Direct AES dependency checksum mismatch: ' + name)
            if not found:
                hashes = hashes.rstrip() + '\n' + locked[0] + '\n'
    if text != module.read_text():
        module.write_text(text)
    if hashes != sums.read_text():
        sums.write_text(hashes)
    target = vendor/'experimental/libbox/routervpn/directaes'
    target.mkdir(parents=True, exist_ok=True)
    for p in (ROOT/'internal/directaes').glob('*.go'):
        if not p.name.endswith('_test.go'):
            (target/p.name).write_bytes(p.read_bytes())


def prepare(vendor):
    vendor=vendor.resolve()
    checkout(vendor)
    registry=vendor/'include/registry.go'
    text=registry.read_text(encoding='utf-8')
    old='\t"github.com/sagernet/sing-box/protocol/shadowsocks"'
    text=replace_once(text,old,old+'\n\t"github.com/sagernet/sing-box/protocol/routervpnwhitening"')
    old='\tshadowsocks.RegisterOutbound(registry)'
    text=replace_once(text,old,old+'\n\troutervpnwhitening.RegisterOutbound(registry)')
    STREAM.prepare(vendor)
    direct_aes(vendor)
    policy=vendor/'experimental/libbox/routervpn/startwhitening';policy.mkdir(parents=True,exist_ok=True)
    for p in (ROOT/'internal/startwhitening').glob('*.go'): (policy/p.name).write_bytes(p.read_bytes())
    adapter=vendor/'protocol/routervpnwhitening';adapter.mkdir(parents=True,exist_ok=True)
    for p in (ROOT/'mobile/startwhitening').glob('*.tmpl'):
        if p.name in STREAM.TEMPLATES: continue
        (adapter/p.name.removesuffix('.tmpl')).write_bytes(p.read_bytes())
    registry.write_bytes(text.encode('utf-8'))
    print('Native authenticated Start Layer source:',digest())

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vendor',type=Path,nargs='?');parser.add_argument('--digest',action='store_true')
    args=parser.parse_args()
    if args.digest: print(digest())
    elif args.vendor: prepare(args.vendor)
    else: parser.error('verified vendor checkout or --digest required')
