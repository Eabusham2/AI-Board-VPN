"""Check the one-shot Linux creator against its original guardian protocol."""
import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('desktop_external', Path(__file__).with_name('prepare-desktop-external.py'))
external = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(external)


class TestLinuxCreator(unittest.TestCase):
    def test_same_channel_and_validation(self):
        result = external.linux_socket_creator().decode()
        self.assertEqual(result, external.linux_socket_creator().decode())
        source = (external.ROOT / 'internal/mobiletor/desktop_socket_linux_helper.go').read_text()
        for name in ('desktopLinuxCreator', 'desktopLinuxReceive', 'desktopLinuxSend', 'desktopLinuxHelperChannel'):
            a = source.index('func '+name+'(')
            b = source.index('\n}', a)+2
            self.assertEqual(result.count(source[a:b]), 1)
        self.assertIn('request.Operation != "create"', result)
        self.assertNotIn('desktopLinuxAllocateAccount(', result)
        self.assertNotIn('desktopLinuxNFTCommand(', result)
        self.assertNotIn('syscall.Connect(', result)
        self.assertEqual(result.count('syscall.Socket('), 1)
        self.assertIn('command := exec.CommandContext(ctx, "/proc/self/exe", "routervpn-owned-socket-helper", "creator")', source)
        self.assertIn('command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "GORACE=atexit_sleep_ms=0"}', source)
        self.assertIn('os.Args[0] != "/proc/self/exe"', result)
        self.assertIn('os.Args[2] != "creator"', result)
        self.assertIn('os.Getuid() == 0', result)
        self.assertIn('len(env) != 3', result)

    def test_incompatible_protocol_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / 'internal/mobiletor'
            path.mkdir(parents=True)
            for item in (external.ROOT/'internal/mobiletor').glob('desktop_socket*.go'):
                shutil.copyfile(item, path/item.name)
            template = Path('mobile/desktop/socket_creator_linux.go.tmpl')
            (root / template).parent.mkdir(parents=True)
            shutil.copyfile(external.ROOT / template, root / template)
            clean = external.linux_socket_creator()
            with patch.object(external, 'ROOT', root):
                self.assertEqual(clean, external.linux_socket_creator())
                src = path/'desktop_socket_linux_helper.go'
                src.write_text(src.read_text().replace('type desktopLinuxRequest struct {', 'type desktopLinuxRequest struct {\n\tRevision int'))
                with self.assertRaises(ValueError):
                    external.linux_socket_creator()


if __name__ == '__main__':
    unittest.main()
