"""Install context-scoped native dialing in one exact pinned Xray checkout."""
from pathlib import Path
import hashlib
ROOT=Path(__file__).resolve().parents[1]
SOURCE_SHA='475d0ff95255b72e8c447aca6ebc1020dcc2ddc5'
OLD='\tif sockopt == nil {\n\t\treturn effectiveSystemDialer.Dial(ctx, src, dest, sockopt)\n\t}'
NEW="\t// AI-Board-VPN native instances own their exact encrypted underlay. Handle\n\t// their requests before resolver/socket-option fallbacks, without replacing\n\t// the ordinary system dialer used by Android's legacy Xray service.\n\tif conn, err, owned := routerVPNScopedDial(ctx, src, dest, sockopt); owned {\n\t\treturn conn, err\n\t}\n\tif sockopt == nil {\n\t\treturn effectiveSystemDialer.Dial(ctx, src, dest, sockopt)\n\t}"

def blobsha(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def inputs():return [Path(__file__).resolve(), ROOT / 'mobile/applexray/scoped_dialer.go.tmpl', ROOT / 'mobile/applexray/stream_reader.go.tmpl',
                     *(ROOT / 'mobile/applexray' / name for name in _STREAM_INPUT_FILES.values())]
def patch(text):
    source=text
    if text.count(NEW)==1:source=text.replace(NEW,OLD,1)
    if blobsha(source.encode())!=SOURCE_SHA or source.count(OLD)!=1:raise ValueError('Pinned Xray system-dial boundary differs')
    result=source.replace(OLD,NEW,1)
    if text not in (source,result):raise ValueError('Partial native system-dial policy')
    return result

def prepare(root):
    path=Path(root)/'transport/internet/dialer.go'
    if path.is_symlink():raise ValueError('Native dialer source may not be a symlink')
    output=patch(path.read_text())
    helpers={path:output}
    for name in ['scoped_dialer.go']:
        helpers[path.parent/('routervpn_'+name)]=(ROOT/'mobile/applexray'/(name+'.tmpl')).read_text()
    for target,text in helpers.items():target.write_text(text)
    print('Verified scoped native Xray system-dialer dispatch')


# The embedded engine prepares two more pinned boundaries after the shared
# parser, with no changes to a separately packaged server or Xray CLI.
_STREAM_READER = 'proxy/routervpn_stream_reader.go'
_STREAM_PATCHES = {
    'proxy/proxy.go': ('d4922b395b1396d65a8c4c0778c6fa5f80be64a80d9f5bb42705ab25812957ec', (
        ('\treader := buf.NewReader(readerConn)\n',
         '\treader := RouterVPNStreamReader(ctx, buf.NewReader(readerConn))\n'),
    )),
    'proxy/vless/outbound/outbound.go': ('bea1695a0b516659346bd2568ee1d089fbd7abf2a9b763df67697e3b3e463b66', (
        ('\t\tserverReader := encoding.DecodeBodyAddons(conn, request, responseAddons)\n',
         '''		serverReader := encoding.DecodeBodyAddons(conn, request, responseAddons)
		readCtx := ctx
		if request.Command == protocol.RequestCommandTCP && core.RouterVPNIsNativeContext(ctx) {
			readCtx = proxy.RouterVPNStreamResponse(ctx)
			if requestAddons.Flow != vless.XRV {
				serverReader = proxy.RouterVPNStreamReader(readCtx, serverReader)
			}
		}
'''),
        ('encoding.XtlsRead(serverReader, clientWriter, timer, conn, trafficState, false, ctx)',
         'encoding.XtlsRead(serverReader, clientWriter, timer, conn, trafficState, false, readCtx)'),
    )),
}


def _stream_edit(name, source, reverse):
    expected, edits = _STREAM_PATCHES[name]
    original = source
    for old, new in reversed(edits) if reverse else edits:
        before, after = (new, old) if reverse else (old, new)
        if source.count(before) != 1:
            raise ValueError('Unexpected native Xray stream boundary in '+name)
        source = source.replace(before, after, 1)
    if hashlib.sha256((source if reverse else original).encode()).hexdigest() != expected:
        raise ValueError('Unexpected native Xray stream input in '+name)
    return source


# The queued connection and non-discarding pipe belong to the same pinned
# core. These adapters are compiled only into the embedded engine. Its
# command-line and server counterparts use the upstream entry points.
_STREAM_INPUT_FILES = {
    'common/net/cnc/routervpn_stream_input.go': 'stream_cnc.go.tmpl',
    'transport/pipe/routervpn_stream_input.go': 'stream_pipe.go.tmpl',
}
_STREAM_INPUT_PINS = {
    'core/functions.go': 'f30cb50cfcd7c864599bc365b0e66df262ace77305c3092094efc6de63892de5',
    'app/dispatcher/default.go': 'd7e095dc32594f860d01ddbb564a4560150de0a95982fc64f1f293c668c01122',
    'common/net/cnc/connection.go': '16fdf35a59e44e8472746e2a226c64999bf994bab90bc677712ae7b8cfc76a4e',
    'common/buf/multi_buffer.go': '060127bcf472bb18c15f901c31e354b32ff7c88a97543470a0f25ce170c2a5d4',
    'transport/pipe/impl.go': '0de070cf4fa0d2cd446e8ddc1bcdf406f77b2f34a69681ccc007d6632ccdcd8a',
    'transport/pipe/pipe.go': '4b60f7dc30aa54fa128b46c68e4ea4512d45d8491740b40d53a9ac90acce9616',
    'transport/pipe/writer.go': 'ee2a9ac64e15de238a9494e7ea410656d6fe306450b926980a6763999994fad5',
}


def _stream_inputs(root, prepared):
    for name, expected in _STREAM_INPUT_PINS.items():
        source = root / name
        if (source.resolve() != source or not source.is_file() or
                hashlib.sha256(source.read_bytes()).hexdigest() != expected):
            raise ValueError('Unexpected Xray stream writer dependency in ' + name)
    output = {}
    for name, template in _STREAM_INPUT_FILES.items():
        path = root / name
        data = (ROOT / 'mobile/applexray' / template).read_bytes()
        if path.resolve() != path:
            raise ValueError('Linked Xray stream writer')
        if path.exists():
            if not prepared or not path.is_file() or path.stat().st_nlink != 1 or path.read_bytes() != data:
                raise ValueError('Unexpected Xray stream writer helper')
        else:
            output[path] = data
    # A previously prepared reader can be upgraded as a unit.
    if output and len(output) != len(_STREAM_INPUT_FILES):
        raise ValueError('Partial native Xray stream writer')
    return output


def prepare_streams(root, shared_prepare):
    # On repeat preparation, restore only verified owned edits for the
    # shared verifier. A partial projection is never accepted as an upgrade.
    root = Path(root).resolve()
    helper = root/_STREAM_READER
    files = {name: root/name for name in _STREAM_PATCHES}
    for target in (*files.values(), helper):
        if target.resolve() != target or target.exists() and (not target.is_file() or target.stat().st_nlink != 1):
            raise ValueError('Invalid native Xray stream source')
    template = (ROOT/'mobile/applexray/stream_reader.go.tmpl').read_bytes()
    prior = {name: path.read_text(encoding='utf-8') for name, path in files.items()}
    prepared = helper.exists()
    additions = _stream_inputs(root, prepared)
    created = []
    if prepared:
        if helper.read_bytes() != template:
            raise ValueError('Unexpected native Xray stream helper')
        plain = {name: _stream_edit(name, text, True) for name, text in prior.items()}
    elif any('RouterVPNStream' in text for text in prior.values()):
        raise ValueError('Unowned native Xray stream changes')
    try:
        if prepared:
            for name, path in files.items():
                path.write_bytes(plain[name].encode())
        shared_prepare(root)
        output = {name: _stream_edit(name, path.read_text(encoding='utf-8'), False)
                  for name, path in files.items()}
        for name, path in files.items():
            path.write_bytes(output[name].encode())
        if not prepared:
            additions[helper] = template
        for path, data in additions.items():
            with path.open('xb') as stream:
                created.append(path)
                stream.write(data)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        for name, path in files.items():
            if not path.is_symlink() and path.is_file():
                path.write_bytes(prior[name].encode())
        raise
