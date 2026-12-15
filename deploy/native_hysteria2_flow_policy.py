"""Add bounded Hysteria2 TCP concurrency to the pinned native app core.

Keep the server installer and other users of the module preparer independent.
The sing-quic copy retains every existing deadline, mask and packet-budget
check. Its only extra file owns the two protected TCP session lifetimes.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('native_hy2_modules', ROOT/'deploy/prepare-hysteria2-deadlines.py')
OWNER = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(OWNER)

OUTBOUND = 'protocol/hysteria2/outbound.go'
ORIGINAL = 'e870992687be29aeee72f97e5e6a5c705e5a2deab199f6d0af6e6e97853854d8'
PREPARED = 'dbe523ff992dc0b9926a038dc650f7b5cb34100861f407b0d2db786b2f26fd86'
SHARED = '4d281954226d2c17a740b7d05e51876bc8f6886f785802a2e399f5748c9795ef'
PREVIOUS = '30c8127bb697eddbb2908c44d0985fe7e5833c6b4504ec4f39baf97d297f4893'
HELPER = 'hysteria2/routervpn_parallel_tcp.go'
TEMPLATE = 'parallel_tcp.go.tmpl'
HELPER_SHA256 = '0e3486ae02c336d7ee06fc9efd2810e3fbf9a88b7bafd17f2ab39ffef1b02188'
SHARED_HELPER_SHA256 = '532c1bf2420e9aaf3aee7fd67be3421d1c1a98611cdf7fa4fa3943f9bc6db73f'
HY2 = OWNER.previous_module_copy(OWNER.HY2)
HY2['extra'][HELPER] = TEMPLATE
MODULES = (OWNER.QUIC, HY2)

EDITS = (
    ('\tclient *hysteria2.Client\n',
     '\tclient *hysteria2.Client\n\tflows  *hysteria2.RouterVPNFlowPair\n'),
    ('\tclient, err := hysteria2.NewClient(hysteria2.ClientOptions{\n',
     '\tclientOptions := hysteria2.ClientOptions{\n'),
    ('\t\tRealmOptions: realmOptions,\n\t})\n',
     '\t\tRealmOptions: realmOptions,\n\t}\n\tclient, err := hysteria2.NewClient(clientOptions)\n'),
    ('\treturn &Outbound{\n',
     '''	var flows *hysteria2.RouterVPNFlowPair
	if routerVPNParallelTCP(tag, options) && common.Contains(networkList, N.NetworkTCP) {
		flows, err = hysteria2.NewRouterVPNFlowPair(client, clientOptions)
		if err != nil {
			_ = client.CloseWithError(err)
			return nil, err
		}
	}
	return &Outbound{
'''),
    ('\t\tclient:  client,\n', '\t\tclient:  client,\n\t\tflows:   flows,\n'),
    ('func outboundTLSOptions(',
     '''// Only the standard protected native routes may share overlapping TCP flows.
// Keep the existing client for specialized graphs and explicit bandwidth limits.
func routerVPNParallelTCP(tag string, o option.Hysteria2OutboundOptions) bool {
	return tag == "proxy" && (o.Detour == "routervpn-node-physical-egress" || o.Detour == "start-layer-aes") &&
		o.Realm == nil && len(o.ServerPorts) == 0 && o.HopInterval == 0 && o.HopIntervalMax == 0 &&
		o.UpMbps == 0 && o.DownMbps == 0 && o.Password != "" &&
		(o.Obfs == nil || o.Obfs.Type == hysteria2.ObfsTypeSalamander) &&
		o.TLS != nil && o.TLS.Enabled && !o.TLS.Insecure && (o.TLS.Engine == "" || o.TLS.Engine == "go") &&
		o.TLS.UTLS == nil && o.TLS.Reality == nil && o.TLS.ECH == nil
}

func outboundTLSOptions('''),
    ('\t\treturn h.client.DialConn(ctx, destination)\n',
     '''		if h.flows != nil && destination.Port != 53 && destination.Port != 853 {
			return h.flows.DialConn(ctx, destination)
		}
		return h.client.DialConn(ctx, destination)
'''),
    ('\th.client.CloseWithError(E.New("network changed"))\n',
     '''	if h.flows != nil {
		_ = h.flows.Retire(E.New("network changed"), false)
		return
	}
	h.client.CloseWithError(E.New("network changed"))
'''),
    ('\treturn h.client.CloseWithError(os.ErrClosed)\n',
     '''	if h.flows != nil {
		return h.flows.Retire(os.ErrClosed, true)
	}
	return h.client.CloseWithError(os.ErrClosed)
'''),
)
CORE_PATCH = {'guards': {OUTBOUND: '6576bf9f13be247f0ffd9d4091c797a3c2a21d66'}, 'patches': {OUTBOUND: EDITS}}

# Accept only the exact previous native projection, including all existing
# ownership checks, when upgrading an already prepared core.
ORDERED_EDITS = (
    ('hysteria2.NewRouterVPNFlowPair(client, clientOptions)',
     'hysteria2.NewRouterVPNFlowPair(client, clientOptions, !orderedPeer.IsValid() && !clientOptions.UDPDisabled)'),
    ('''type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *hysteria2.Client
	flows  *hysteria2.RouterVPNFlowPair
}''',
     '''type Outbound struct {
	outbound.Adapter
	logger      logger.ContextLogger
	client      *hysteria2.Client
	flows       *hysteria2.RouterVPNFlowPair
	orderedPeer M.Socksaddr
}'''),
    ('\tif routerVPNParallelTCP(tag, options) && common.Contains(networkList, N.NetworkTCP) {',
     '\torderedPeer := routerVPNOrderedPeer(ctx, tag, options)\n\tif (routerVPNParallelTCP(tag, options) || orderedPeer.IsValid()) && common.Contains(networkList, N.NetworkTCP) {'),
    ('''	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeHysteria2, tag, networkList, options.DialerOptions),
		logger:  logger,
		client:  client,
		flows:   flows,
	}, nil''',
     '''	return &Outbound{
		Adapter:     outbound.NewAdapterWithDialerOptions(C.TypeHysteria2, tag, networkList, options.DialerOptions),
		logger:      logger,
		client:      client,
		flows:       flows,
		orderedPeer: orderedPeer,
	}, nil'''),
    ('''// Only the standard protected native routes may share overlapping TCP flows.
// Keep the existing client for specialized graphs and explicit bandwidth limits.
func routerVPNParallelTCP(tag string, o option.Hysteria2OutboundOptions) bool {
	return tag == "proxy" && (o.Detour ==''',
     '''const routerVPNChildTag = "routervpn-custom-1-proxy"

type routerVPNChildKey struct{}
type routerVPNChild struct {
	tls          *option.OutboundTLSOptions
	target, peer M.Socksaddr
	detour       string
}

// Only the native command passes its verified, parsed two-unit node here.
// Bind admission to that parse's TLS object. A copied JSON tag grants nothing.
func RouterVPNWithOrderedShadowsocks(ctx context.Context, graph option.Options, layer, root string) context.Context {
	const physical = "routervpn-node-physical-egress"
	rows := graph.Outbounds
	if ctx == nil || ctx.Err() != nil || graph.Route == nil || graph.Route.Final != "proxy" ||
		len(graph.Endpoints) != 0 || (len(rows) != 3 && len(rows) != 4) ||
		rows[0].Tag != "proxy" || rows[0].Type != "shadowsocks" ||
		rows[1].Tag != routerVPNChildTag || rows[1].Type != "hysteria2" ||
		rows[len(rows)-1].Tag != physical || rows[len(rows)-1].Type != "routervpn-desktop-node-physical" {
		return ctx
	}
	ss, ok := rows[0].Options.(*option.ShadowsocksOutboundOptions)
	if !ok || ss == nil || ss.Detour != routerVPNChildTag || ss.Method != "2022-blake3-aes-256-gcm" ||
		ss.Password == "" || ss.ServerPort == 0 || !ss.ServerOptions.Build().IsIP() ||
		ss.Plugin != "" || ss.PluginOptions != "" || ss.Multiplex != nil || ss.UDPOverTCP != nil || ss.Network != "" {
		return ctx
	}
	child, ok := rows[1].Options.(*option.Hysteria2OutboundOptions)
	if !ok || child == nil || !routerVPNParallelOptions(*child) || child.ServerPort == 0 ||
		!child.ServerOptions.Build().IsIP() || child.Network != "" || child.DomainResolver != nil {
		return ctx
	}
	switch layer {
	case "", "off":
		if len(rows) != 3 || root != routerVPNChildTag || child.Detour != physical {
			return ctx
		}
	case "direct-aes-256-gcm":
		if len(rows) != 4 || root != "start-layer-aes" || child.Detour != root || child.Server != "127.0.0.1" ||
			rows[2].Tag != root || rows[2].Type != "routervpn-direct-aes" {
			return ctx
		}
	default:
		return ctx
	}
	return context.WithValue(ctx, routerVPNChildKey{}, routerVPNChild{
		tls: child.TLS, target: child.ServerOptions.Build(), peer: ss.ServerOptions.Build(), detour: child.Detour,
	})
}

func routerVPNOrderedPeer(ctx context.Context, tag string, o option.Hysteria2OutboundOptions) M.Socksaddr {
	if tag == routerVPNChildTag && routerVPNParallelOptions(o) {
		c, ok := ctx.Value(routerVPNChildKey{}).(routerVPNChild)
		if ok && c.tls == o.TLS && c.target == o.ServerOptions.Build() && c.detour == o.Detour {
			return c.peer
		}
	}
	return M.Socksaddr{}
}

// The carrier sees the Shadowsocks receiver as its destination. Its retained
// parent metadata still identifies the application flow, including TCP DNS.
func (h *Outbound) routerVPNParallelStream(ctx context.Context, destination M.Socksaddr) bool {
	if !h.orderedPeer.IsValid() {
		return true
	}
	meta := adapter.ContextFrom(ctx)
	return destination == h.orderedPeer && meta != nil && meta.Outbound == "proxy" &&
		meta.Destination.IsValid() && meta.Destination.Port != 0 &&
		meta.Destination.Port != 53 && meta.Destination.Port != 853
}

// Keep the original primary selector independent of ordered-node admission.
func routerVPNParallelTCP(tag string, o option.Hysteria2OutboundOptions) bool {
	return tag == "proxy" && routerVPNParallelOptions(o)
}

func routerVPNParallelOptions(o option.Hysteria2OutboundOptions) bool {
	return (o.Detour =='''),
    ('\t\tif h.flows != nil && destination.Port != 53 && destination.Port != 853 {',
     '\t\tif h.flows != nil && destination.Port != 53 && destination.Port != 853 && h.routerVPNParallelStream(ctx, destination) {'),
)
ORDERED_PATCH = {'guards': {OUTBOUND: 'f13e73810d3eeca55851fcb29fd76d3bdf704164'}, 'patches': {OUTBOUND: ORDERED_EDITS}}


def inputs():
    return [Path(__file__).resolve(), *OWNER.inputs()]


def owned(root, name):
    path = root/name
    if path.resolve() != path or path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError('Expected owned native Hysteria2 input: ' + name)
    return path


def plan(vendor):
    vendor = Path(vendor).absolute()
    if vendor.is_symlink() or not vendor.is_dir():
        raise ValueError('Invalid native Hysteria2 core')
    vendor = vendor.resolve()
    head = subprocess.check_output(['git', '-C', str(vendor), 'rev-parse', 'HEAD'], text=True).strip()
    if head != OWNER.CORE:
        raise ValueError('Hysteria2 flows require the pinned native core')
    # A prepared Windows module file can use CRLF. Accept only these two
    # line endings for the exact declaration. Go sources stay byte-pinned.
    declaration, newline, _ = owned(vendor, 'go.mod').read_bytes().partition(b'\n')
    module = b'module github.com/sagernet/sing-box'
    if not newline or declaration not in (module, module + b'\r'):
        raise ValueError('Unexpected native Hysteria2 module declaration')
    template = owned(ROOT, 'mobile/hysteria2/' + TEMPLATE).read_bytes()
    if hashlib.sha256(template).hexdigest() != HELPER_SHA256:
        raise ValueError('Native Hysteria2 flow helper changed')
    path = owned(vendor, OUTBOUND)
    raw = path.read_bytes()
    prepared = hashlib.sha256(raw).hexdigest() == PREPARED
    if hashlib.sha256(raw).hexdigest() == SHARED:
        raw = OWNER.transform(dict(ORDERED_PATCH, patches={OUTBOUND: ORDERED_EDITS[1:]}), OUTBOUND, raw, reverse=True)
    previous = OWNER.transform(ORDERED_PATCH, OUTBOUND, raw, reverse=True) if prepared else raw
    upgrading = hashlib.sha256(previous).hexdigest() == PREVIOUS
    original = OWNER.transform(CORE_PATCH, OUTBOUND, previous, reverse=True) if upgrading else previous
    if hashlib.sha256(original).hexdigest() != ORIGINAL:
        raise ValueError('Unexpected native Hysteria2 outbound source')
    standard = OWNER.transform(CORE_PATCH, OUTBOUND, original)
    if hashlib.sha256(standard).hexdigest() != PREVIOUS:
        raise ValueError('Native Hysteria2 primary policy changed')
    expected = OWNER.transform(ORDERED_PATCH, OUTBOUND, standard)
    if hashlib.sha256(expected).hexdigest() != PREPARED or prepared and expected != raw:
        raise ValueError('Hysteria2 outbound source does not match the complete patch')
    return vendor, path, expected, template, prepared, upgrading


def verify(vendor, go='go', env=None):
    vendor, _, _, _, prepared, _ = plan(vendor)
    if not prepared:
        raise ValueError('Native Hysteria2 TCP routing is missing')
    OWNER.verify(vendor, go, env, modules=MODULES)


def upgrade_pair(vendor, spec):
    # Upgrade only the previous exact paired projection. The desktop packet
    # receiver has its own source pin and must be verified in its actual form.
    vendor, path, expected, template, prepared, upgrading = plan(vendor)
    if prepared or not upgrading:
        return False
    before = path.read_bytes()
    helper = owned(vendor, spec['copy'] + '/' + HELPER)
    old = helper.read_bytes()
    if hashlib.sha256(old).hexdigest() != SHARED_HELPER_SHA256:
        raise ValueError('Unexpected previous Hysteria2 flow helper')
    helper.write_bytes(template)
    try:
        OWNER.verify(vendor, modules=(OWNER.QUIC, spec))
        if path.read_bytes() != before:
            raise ValueError('Hysteria2 outbound changed during upgrade')
        path.write_bytes(expected)
    except BaseException:
        helper.write_bytes(old)
        raise
    return True


def prepare(vendor):
    vendor, path, expected, template, prepared, upgrading = plan(vendor)
    if prepared or upgrading and upgrade_pair(vendor, HY2):
        verify(vendor)
        return
    module = vendor/HY2['copy']
    helper = module/HELPER
    if not upgrading and module.exists() and not helper.exists():
        # Upgrade an already prepared Direct AES copy only after reconstructing
        # the exact previous module checksum and checking its Go replacement.
        OWNER.module_plan(vendor, modules=MODULES, allow_previous=True)
        OWNER.verify_tree(OWNER.HY2, module)
        with helper.open('xb') as output:
            output.write(template)
    if upgrading:
        OWNER.verify(vendor, modules=MODULES)
    else:
        OWNER.prepare(vendor, modules=MODULES)
    if hashlib.sha256(owned(vendor, OUTBOUND).read_bytes()).hexdigest() != (PREVIOUS if upgrading else ORIGINAL):
        raise ValueError('Native Hysteria2 outbound changed during preparation')
    path.write_bytes(expected)
    verify(vendor)
    print('Verified native Hysteria2 paired TCP sessions and primary UDP ownership')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('vendor', type=Path)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    verify(args.vendor) if args.verify else prepare(args.vendor)
