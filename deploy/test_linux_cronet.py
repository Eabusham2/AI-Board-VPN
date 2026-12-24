"""Regression tests for the Linux desktop Naive library pin. No downloads."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('native_runtime', Path(__file__).with_name('build-native-runtime.py'))
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


class LinuxCronet(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mod, self.sums = self.root / 'go.mod', self.root / 'go.sum'
        self.env = dict(os.environ, GOWORK='off', GOTOOLCHAIN='local', GOPROXY='off', GOFLAGS='',
                        GOOS='linux', GOARCH='arm64')
        self.name = 'github.com/sagernet/cronet-go/lib/linux_'
        self.original = 'module github.com/sagernet/sing-box\n\ngo 1.24.0\n\n'
        self.original += ''.join('require '+self.name+arch+' '+NATIVE.CRONET_VERSION+' // indirect\n'
                                 for arch in ('arm64', 'amd64'))
        self.mod.write_text(self.original)
        self.sums.write_text('')

    def test_target_only(self):
        for arch, (checksum, mod_checksum, _) in NATIVE.LINUX_CRONET.items():
            self.mod.write_text(self.original)
            self.sums.write_text('')
            env = dict(self.env, GOARCH=arch)
            NATIVE.pin_linux_cronet(self.root, env)
            line = self.name+arch+' '+NATIVE.LINUX_CRONET_VERSION
            self.assertIn(line, self.mod.read_text())
            self.assertEqual(self.mod.read_text().count(NATIVE.CRONET_VERSION), 1)
            self.assertEqual(self.sums.read_text().splitlines(), [line+' '+checksum, line+'/go.mod '+mod_checksum])
            before = self.mod.read_bytes(), self.sums.read_bytes()
            NATIVE.pin_linux_cronet(self.root, env)
            self.assertEqual(before, (self.mod.read_bytes(), self.sums.read_bytes()))

    def test_other_platforms(self):
        for system in ('darwin', 'windows', 'android'):
            NATIVE.pin_linux_cronet(self.root, dict(self.env, GOOS=system))
            self.assertEqual(self.mod.read_text(), self.original)
            self.assertEqual(self.sums.read_bytes(), b'')

    def test_source_and_sum_drift(self):
        for change in (self.original.replace(NATIVE.CRONET_VERSION, 'v0.0.1'),
                       self.original + 'replace '+self.name+'arm64 => ./unowned\n',
                       self.original.replace('sagernet/sing-box', 'example.com/unowned')):
            self.mod.write_text(change)
            with self.assertRaises(ValueError):
                NATIVE.pin_linux_cronet(self.root, self.env)
        self.mod.write_text(self.original)
        self.sums.write_text(self.name+'arm64 '+NATIVE.LINUX_CRONET_VERSION+' h1:bad\n')
        with self.assertRaises(ValueError):
            NATIVE.pin_linux_cronet(self.root, self.env)

    def test_wrong_elf_or_license(self):
        files = {'libcronet.so': {'sha256': NATIVE.LINUX_CRONET['arm64'][2]},
                 'CRONET-LICENSE': {'sha256': NATIVE.LINUX_CRONET_LICENSE}}
        NATIVE.verify_linux_cronet('arm64', files)
        with self.assertRaises(ValueError):
            NATIVE.verify_linux_cronet('amd64', files)
        files['CRONET-LICENSE']['sha256'] = '0'*64
        with self.assertRaises(ValueError):
            NATIVE.verify_linux_cronet('arm64', files)


if __name__ == '__main__':
    unittest.main()
