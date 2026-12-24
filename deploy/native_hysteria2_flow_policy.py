"""Add bounded Hysteria2 TCP concurrency to the pinned native app core.

Keep the server installer and other users of the module preparer independent.
The sing-quic copy retains every existing deadline, mask and packet-budget
check. Its extra file owns each bounded protected TCP session lifetime.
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
PRIOR_ORDERED = 'dbe523ff992dc0b9926a038dc650f7b5cb34100861f407b0d2db786b2f26fd86'
PRIOR_EDGE = 'a16fff943a7afd79edfba2e4ec785d678cb63e020d678bf8236df6b2e7c4dc44'
PRIOR_STREAM = '6af4c67794222f49169949f7084dc6fef73db1e1341ef1e93c951c4ada3a1721'
PRIOR_OPEN = '8ca8e6888da851f20e50108febbd3651b327a8442bcaa14343c8d94e0aeaa1c0'
PREPARED = 'a9b9b790c8a19d58783e94699efe8e0fc3785152118e89f6182a20d84d908328'
PRIOR_LAB = 'd4414c8ac117bc1d199a626d5ad4f1c8029d2c39b269a9bd9b3bb099a58c356d'
PRIOR_ISOLATED = '8dcd32a29b9df3d20754decc4c30eaf54667b1cdced665e9dae1a1f0ef9c9b16'
SHARED = '4d281954226d2c17a740b7d05e51876bc8f6886f785802a2e399f5748c9795ef'
PREVIOUS = '30c8127bb697eddbb2908c44d0985fe7e5833c6b4504ec4f39baf97d297f4893'
HELPER = 'hysteria2/routervpn_parallel_tcp.go'
TEMPLATE = 'parallel_tcp.go.tmpl'
PAIR_HELPER_SHA256 = '0e3486ae02c336d7ee06fc9efd2810e3fbf9a88b7bafd17f2ab39ffef1b02188'
SLOTS_HELPER_SHA256 = 'a845133c0cd3fdc1c2c8f918faf76e0ccd7ca585a75aff20290af2d6fe5f39cd'
FOUR_SLOT_HELPER_SHA256 = '984ce42fe1046c4d53b9377f2f3e77a69ffde83699eac786f5dda6c2eb2a0f4c'
PRIMARY_HELPER_SHA256 = 'f50c35420e4d83a384f6d46e8f26f76414aee578a1d45288c874200cb681e36e'
HELPER_SHA256 = '765e85d778317267439870dd05219a4b7fe2abb41bd1b0ea969a4a9f3ac67af2'
SHARED_HELPER_SHA256 = '532c1bf2420e9aaf3aee7fd67be3421d1c1a98611cdf7fa4fa3943f9bc6db73f'
# The native client alone selects this policy. In particular, a delayed
# RTT while the link is busy should not grant the sender more data on
# every round. Base growth on delivered bytes and path propagation. Keep
# the old ceilings and the ordinary connection-level allocation checks.
PRIOR_QUIC = OWNER.QUIC
OWNER.QUIC = OWNER.previous_module_copy(PRIOR_QUIC)
OWNER.QUIC['previous'] = PRIOR_QUIC
OWNER.QUIC['copy'] = 'routervpn-native-quic-credit'
OWNER.QUIC['guards']['flow_controller_base.go'] = '2062e4ed6a72bcb0fece56b1d8cd247dcc8c42dd'
OWNER.QUIC['patches']['interface.go'] += (
    ('\tRouterVPNMaxUDPPayloadSize uint16\n', '\tRouterVPNMaxUDPPayloadSize uint16\n\tRouterVPNAdaptiveStreamCredit bool\n'),
)
OWNER.QUIC['patches']['config.go'] += (
    ('\t\tRouterVPNMaxUDPPayloadSize:       config.RouterVPNMaxUDPPayloadSize,\n',
     '\t\tRouterVPNMaxUDPPayloadSize:       config.RouterVPNMaxUDPPayloadSize,\n'
     '\t\tRouterVPNAdaptiveStreamCredit:    config.RouterVPNAdaptiveStreamCredit,\n'),
)
OWNER.QUIC['patches']['connection.go'] += (
    ('\treturn newStreamFlowController(\n', '\tcontroller := newStreamFlowController(\n'),
    ('''		initialSendWindow,
		c.rttStats,
		c.logger,
	)
''','''		initialSendWindow,
		c.rttStats,
		c.logger,
	)
	controller.routerVPNAdaptive = c.config.RouterVPNAdaptiveStreamCredit &&
		c.perspective == protocol.PerspectiveClient && protocol.StreamTypeOf(id) == protocol.StreamTypeBidi &&
		protocol.StreamInitiator(id) == c.perspective
	return controller
'''),
)
OWNER.QUIC['patches']['flow_controller_base.go'] = (
    ('type receiveFlowController struct {\n','type receiveFlowController struct {\n\trouterVPNAdaptive bool\n'),
    ('''	fraction := float64(bytesReadInEpoch) / float64(c.receiveWindowSize)
''','''	// A queueing delay is not a propagation delay. On an established,
	// short path use the measured drain rate instead of multiplying an
	// inflated RTT. Maintain at least two trips in flight on longer LANs.
	if c.routerVPNAdaptive {
		if base := c.rttStats.MinRTT(); base > 0 && base <= 12*time.Millisecond {
			elapsed := now.Sub(c.epochStartTime)
			if elapsed > 0 && elapsed <= 250*time.Millisecond {
				goal := max(6*time.Millisecond, 2*base)
				needed := protocol.ByteCount(float64(bytesReadInEpoch) * float64(goal) / float64(elapsed))
				needed = min(c.maxReceiveWindowSize, max(64<<10, needed))
				// Only withdraw unadvertised credit. Keep the right edge
				// strictly increasing and avoid a zero-credit update.
				left := c.receiveWindow - c.bytesRead
				current := c.receiveWindowSize
				if needed < current*3/4 && rtt > base+time.Millisecond {
					c.receiveWindowSize = max(current*3/4, left+1)
				} else if needed > current {
					next := min(2*current, needed)
					if c.allowWindowIncrease == nil || c.allowWindowIncrease(next-current) {
						c.receiveWindowSize = next
					}
				}
				c.startNewAutoTuningEpoch(now)
				return
			}
		}
	}
	fraction := float64(bytesReadInEpoch) / float64(c.receiveWindowSize)
'''),
)


FIRST_CREDIT = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (FIRST_CREDIT, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ('	routerVPNAdaptive bool\n', '''	routerVPNAdaptive bool
	routerVPNRecent   protocol.ByteCount
	routerVPNPressure bool
'''),
    ('''				goal := max(6*time.Millisecond, 2*base)
				needed := protocol.ByteCount(float64(bytesReadInEpoch) * float64(goal) / float64(elapsed))
				needed = min(c.maxReceiveWindowSize, max(64<<10, needed))''',
     '''				// A window update follows consumption of a quarter of the
				// credit. Allow for its return trip before the peer stalls.
				goal := max(8*time.Millisecond, 2*base)
				needed := protocol.ByteCount(float64(bytesReadInEpoch) * float64(goal) / float64(elapsed))
				needed = min(c.maxReceiveWindowSize, max(64<<10, needed))
				// Preserve recent demonstrated capacity through one busy
				// scheduler tick. Decay on sustained pressure and reset
				// after idleness. No pacing or waiting is introduced.
				prior := c.routerVPNRecent
				c.routerVPNRecent = max(needed, prior-prior/8)
				delayed := rtt > base+2*time.Millisecond
				pressure := delayed && c.routerVPNPressure
				c.routerVPNPressure = delayed
				if !pressure {
					needed = max(needed, c.routerVPNRecent)
				}'''),
    ('if needed < current*3/4 && rtt > base+time.Millisecond {',
     'if needed < current*3/4 && (pressure || elapsed > 3*goal) {'),
    ('''				c.startNewAutoTuningEpoch(now)
				return
			}
		}
	}
	fraction :=''',
     '''				c.startNewAutoTuningEpoch(now)
				return
			}
		}
		c.routerVPNPressure = false
		c.routerVPNRecent = 0
	}
	fraction :='''),
)

# Probe for unused credit only after an unqueued epoch. A static
# minimum based on an advertised bandwidth would penalize slower links.
DELAY_CREDIT = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (DELAY_CREDIT, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ('goal := max(8*time.Millisecond, 2*base)', 'goal := max(6*time.Millisecond, 2*base)'),
    ('delayed := rtt > base+2*time.Millisecond', 'delayed := rtt > base+time.Millisecond'),
    ("""				if needed < current*3/4 && (pressure || elapsed > 3*goal) {""",
     """				// Consumption can underestimate capacity once a sender is
				// waiting for credit. Recover without waiting for a new flow.
				if !delayed && elapsed <= goal && c.highestReceived <= c.bytesRead+current/4 {
					probe := min(c.maxReceiveWindowSize, current+current/8)
					needed = max(needed, probe)
				}
				if needed < current*3/4 && (pressure || elapsed > 3*goal) {"""),
)


# A protected TCP-only client can release its temporary queue constraint
# when one stream owns the session. A new overlapping dial restores it.
# The stream never consults application state while holding transport locks.
SLOT_CREDIT = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (SLOT_CREDIT, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ('	"sync"\n', '	"sync"\n	"sync/atomic"\n'),
    ('type receiveFlowController struct {', '''// Attach only before the first application Read. Keep the controller
// lock on installation. Load the epoch-specific flag without calling back
// into the stream owner, which may itself be retiring the connection.
func (s *Stream) RouterVPNSharedCredit(shared *atomic.Bool) {
	if shared == nil || s == nil || s.receiveStr == nil || s.receiveStr.flowController == nil {
		return
	}
	c := s.receiveStr.flowController
	c.mutex.Lock()
	if c.routerVPNAdaptive && c.routerVPNShared == nil && c.bytesRead == 0 {
		c.routerVPNShared = shared
	}
	c.mutex.Unlock()
}

type receiveFlowController struct {
	routerVPNShared *atomic.Bool'''),
    ('	if c.routerVPNAdaptive {', '''	if c.routerVPNAdaptive && c.routerVPNShared != nil && !c.routerVPNShared.Load() {
		c.routerVPNPressure = false
		c.routerVPNRecent = 0
	} else if c.routerVPNAdaptive {'''),
)

# Two overlapping TCP requests can still drain the link as fast as data
# arrives. A shared session by itself is not evidence of receiver pressure.
# Use normal QUIC growth until there is a queue or RTT inflation. This
# applies only to the dedicated, authenticated TCP slots with shared state.
DRAIN_CREDIT = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (DRAIN_CREDIT, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ('if c.routerVPNAdaptive && c.routerVPNShared != nil && !c.routerVPNShared.Load() {',
     '''if c.routerVPNAdaptive && c.routerVPNShared != nil &&
		(!c.routerVPNShared.Load() || (c.highestReceived <= c.bytesRead &&
			c.rttStats.MinRTT() > 0 && rtt <= c.rttStats.MinRTT()+time.Millisecond)) {'''),
    # An idle application can take longer than three trips to consume a
    # window. Shrink a shared slot only with independent evidence of delay.
    ('if needed < current*3/4 && (pressure || elapsed > 3*goal) {',
     'if needed < current*3/4 && (pressure || elapsed > 3*goal && (delayed || c.routerVPNShared == nil)) {'),
)


# QUIC normally sends a window update after consuming one quarter. On a
# shared short-RTT connection a small, fully drained stream window can run
# out while that notification is in flight. Let the next ACK advertise the
# bytes already delivered sooner. This changes neither the window size nor
# the connection budget, and never waits for another packet.
BEFORE_REFILL = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (BEFORE_REFILL, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ('	bytesRemaining := c.receiveWindow - c.bytesRead\n',
     '''	bytesRemaining := c.receiveWindow - c.bytesRead
	if c.routerVPNAdaptive && c.routerVPNShared != nil && c.routerVPNShared.Load() &&
		c.receiveWindowSize >= 128<<10 && c.receiveWindowSize <= 1<<20 &&
		c.highestReceived <= c.bytesRead+c.receiveWindowSize/8 &&
		bytesRemaining <= c.receiveWindowSize-c.receiveWindowSize/8 {
		if base := c.rttStats.MinRTT(); base > 0 && base <= 12*time.Millisecond {
			return true
		}
	}
'''),
)

# A window that exactly equals the measured bytes per trip is too small
# when replenishment starts partway through the window. Recover only that
# fraction for a draining shared reader, with the same limits and admission.
BEFORE_LEAD = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (BEFORE_LEAD, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ("""				if needed < current*3/4 && (pressure || elapsed > 3*goal && (delayed || c.routerVPNShared == nil)) {""",
     """				// At the first refill 7/8 of the grant is still available.
				// Do not replenish speculative capacity on a stalled reader,
				// a congested path or an ineligible stream.
				if c.routerVPNShared != nil && c.routerVPNShared.Load() &&
					current >= 128<<10 && current <= 1<<20 &&
					c.highestReceived <= c.bytesRead+current/8 &&
					elapsed <= goal && rtt <= max(8*time.Millisecond, 2*base) &&
					needed >= current*7/8 {
					needed = min(c.maxReceiveWindowSize, 1<<20, needed+(needed+6)/7)
				}
				if needed < current*3/4 && (pressure || elapsed > 3*goal && (delayed || c.routerVPNShared == nil)) {"""),
)


# A stream that consumed the last advertised byte can spend part of the
# measurement interval waiting for credit. Do not treat that wait as a
# permanent estimate of the physical rate. Limit speculative recovery to
# one early refill on a drained low-delay path. Keep normal, measured
# demand above the small-window range and the connection owner's budget.
BEFORE_STARVATION = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (BEFORE_STARVATION, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ('''					needed = min(c.maxReceiveWindowSize, 1<<20, needed+(needed+6)/7)
				}''',
     '''					needed = max(needed, min(c.maxReceiveWindowSize, 1<<20, needed+(needed+6)/7))
				} else if c.routerVPNShared != nil && c.routerVPNShared.Load() &&
					current >= 128<<10 && current < 1<<20 &&
					c.highestReceived == c.bytesRead && c.receiveWindow == c.bytesRead &&
					rtt <= goal && elapsed <= 2*goal {
					needed = max(needed, min(c.maxReceiveWindowSize, 1<<20, current+current/8))
				}'''),
)


# A stalled sender can make a fast reader look slow. When the entire small
# grant has just drained, use one bounded recovery step even if a previous
# congestion response brought it below the normal early-refill threshold.
# Leave unread data, long delays and explicit budgets on the original path.
BEFORE_RECOVERY = OWNER.previous_module_copy(OWNER.QUIC)
OWNER.QUIC['upgrade_from'] = (BEFORE_RECOVERY, 'flow_controller_base.go')
OWNER.QUIC['patches']['flow_controller_base.go'] += (
    ("""					current >= 128<<10 && current < 1<<20 &&
					c.highestReceived == c.bytesRead && c.receiveWindow == c.bytesRead &&
					rtt <= goal && elapsed <= 2*goal {""",
     """					current >= 64<<10 && current < 1<<20 &&
					c.highestReceived == c.bytesRead && left >= 0 && left < current/8 &&
					rtt <= max(goal, 8*time.Millisecond) && elapsed <= 2*goal {
					// The rate estimate includes the wait for MAX_STREAM_DATA.
					// Never reduce the next grant because of that wait alone."""),
)
HY2 = OWNER.previous_module_copy(OWNER.HY2)
HY2['extra'][HELPER] = TEMPLATE

# Public Hysteria2 server builds use OWNER.HY2 unchanged. For native masked
# clients, start with credit for a short burst. The QUIC implementation
# increases the windows as data is consumed, up to its original ceilings.
# Keep explicit limits and specialized transports on their selected policy.
CLIENT_SOURCE = 'hysteria2/client.go'
BASE_PAIR = OWNER.previous_module_copy(HY2)
HY2['upgrade_from'] = (BASE_PAIR, CLIENT_SOURCE)
HY2['patches'][CLIENT_SOURCE] += (
    ('''	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
''', '''	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	if options.SalamanderPassword != "" && options.GeckoPassword == "" && options.RealmOptions == nil &&
		len(options.ServerPorts) == 0 && options.SendBPS == 0 && options.ReceiveBPS == 0 &&
		options.QUICOptions.StreamReceiveWindow == 0 && options.QUICOptions.ConnectionReceiveWindow == 0 {
		quicConfig.InitialStreamReceiveWindow = min(256<<10, quicConfig.MaxStreamReceiveWindow)
		quicConfig.InitialConnectionReceiveWindow = min(1<<20, quicConfig.MaxConnectionReceiveWindow)
	}
'''),
)
INITIAL_CREDIT = OWNER.previous_module_copy(HY2)
HY2['upgrade_from'] = (INITIAL_CREDIT, CLIENT_SOURCE)
HY2['patches'][CLIENT_SOURCE] += (
    ('\t\tquicConfig.InitialStreamReceiveWindow = min(256<<10, quicConfig.MaxStreamReceiveWindow)\n',
     '\t\tquicConfig.RouterVPNAdaptiveStreamCredit = true\n'
     '\t\tquicConfig.InitialStreamReceiveWindow = min(256<<10, quicConfig.MaxStreamReceiveWindow)\n'),
)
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


EDGE_PATCH = {'guards': {OUTBOUND: '2c4b6d28e6a41cd8d6f6b91706164664f63bcad8'}, 'patches': {OUTBOUND: (
    ('''type Outbound struct {
	outbound.Adapter
	logger      logger.ContextLogger
	client      *hysteria2.Client
	flows       *hysteria2.RouterVPNFlowPair
	orderedPeer M.Socksaddr
}

''',
     '''type Outbound struct {
	outbound.Adapter
	logger        logger.ContextLogger
	client        *hysteria2.Client
	flows         *hysteria2.RouterVPNFlowPair
	orderedPeer   M.Socksaddr
	orderedParent string
}

'''),
    ('''	var flows *hysteria2.RouterVPNFlowPair
	orderedPeer := routerVPNOrderedPeer(ctx, tag, options)
	if (routerVPNParallelTCP(tag, options) || orderedPeer.IsValid()) && common.Contains(networkList, N.NetworkTCP) {
		flows, err = hysteria2.NewRouterVPNFlowPair(client, clientOptions, !orderedPeer.IsValid() && !clientOptions.UDPDisabled)
''',
     '''	var flows *hysteria2.RouterVPNFlowPair
	orderedPeer := routerVPNOrderedPeer(ctx, tag, options)
	var orderedParent string
	if orderedPeer.IsValid() {
		orderedParent = ctx.Value(routerVPNChildKey{}).(routerVPNChild).parent
	}
	if (routerVPNParallelTCP(tag, options) || orderedPeer.IsValid()) && common.Contains(networkList, N.NetworkTCP) {
		flows, err = hysteria2.NewRouterVPNFlowPair(client, clientOptions, !orderedPeer.IsValid() && !clientOptions.UDPDisabled)
'''),
    ('''	}
	return &Outbound{
		Adapter:     outbound.NewAdapterWithDialerOptions(C.TypeHysteria2, tag, networkList, options.DialerOptions),
		logger:      logger,
		client:      client,
		flows:       flows,
		orderedPeer: orderedPeer,
	}, nil
}
''',
     '''	}
	return &Outbound{
		Adapter:       outbound.NewAdapterWithDialerOptions(C.TypeHysteria2, tag, networkList, options.DialerOptions),
		logger:        logger,
		client:        client,
		flows:         flows,
		orderedPeer:   orderedPeer,
		orderedParent: orderedParent,
	}, nil
}
'''),
    ('''type routerVPNChildKey struct{}
type routerVPNChild struct {
	tls          *option.OutboundTLSOptions
	target, peer M.Socksaddr
	detour       string
}

''',
     '''type routerVPNChildKey struct{}
type routerVPNChild struct {
	parent, carrier string
	tls             *option.OutboundTLSOptions
	target, peer    M.Socksaddr
	detour          string
}

'''),
    ('''	return context.WithValue(ctx, routerVPNChildKey{}, routerVPNChild{
		tls: child.TLS, target: child.ServerOptions.Build(), peer: ss.ServerOptions.Build(), detour: child.Detour,
	})
}

func routerVPNOrderedPeer(ctx context.Context, tag string, o option.Hysteria2OutboundOptions) M.Socksaddr {
	if tag == routerVPNChildTag && routerVPNParallelOptions(o) {
		c, ok := ctx.Value(routerVPNChildKey{}).(routerVPNChild)
		if ok && c.tls == o.TLS && c.target == o.ServerOptions.Build() && c.detour == o.Detour {
			return c.peer
		}
''',
     '''	return context.WithValue(ctx, routerVPNChildKey{}, routerVPNChild{
		tls: child.TLS, target: child.ServerOptions.Build(), peer: ss.ServerOptions.Build(), detour: child.Detour,
		parent: "proxy", carrier: routerVPNChildTag,
	})
}

// Bind a verified Shadowsocks -> Hysteria2 edge to the exact protected
// carrier. The two tags come from the retained graph's application path.
func RouterVPNWithStreamEdge(ctx context.Context, graph option.Options, layer, root, parent, carrier string) context.Context {
	const physical = "routervpn-node-physical-egress"
	if ctx == nil || ctx.Err() != nil || graph.Route == nil || graph.Route.Final != "proxy" ||
		parent == "" || carrier == "" || parent == carrier || parent == physical || carrier == physical {
		return ctx
	}
	var ss *option.ShadowsocksOutboundOptions
	var child *option.Hysteria2OutboundOptions
	var found, start bool
	for _, row := range graph.Outbounds {
		switch row.Tag {
		case parent:
			if ss != nil || row.Type != "shadowsocks" {
				return ctx
			}
			ss, _ = row.Options.(*option.ShadowsocksOutboundOptions)
			if ss == nil {
				return ctx
			}
		case carrier:
			if child != nil || row.Type != "hysteria2" {
				return ctx
			}
			child, _ = row.Options.(*option.Hysteria2OutboundOptions)
			if child == nil {
				return ctx
			}
		case "start-layer-aes":
			if start || row.Type != "routervpn-direct-aes" {
				return ctx
			}
			start = true
		case physical:
			if found || row.Type != "routervpn-desktop-node-physical" {
				return ctx
			}
			found = true
		}
	}
	if !found || ss == nil || child == nil || ss.Detour != carrier || ss.Method != "2022-blake3-aes-256-gcm" ||
		ss.Password == "" || ss.ServerPort == 0 || !ss.ServerOptions.Build().IsIP() ||
		ss.Plugin != "" || ss.PluginOptions != "" || ss.Multiplex != nil || ss.UDPOverTCP != nil || ss.Network != "" ||
		!routerVPNParallelOptions(*child) || child.ServerPort == 0 || !child.ServerOptions.Build().IsIP() ||
		child.Network != "" || child.DomainResolver != nil {
		return ctx
	}
	switch layer {
	case "", "off":
		if start || root != carrier || child.Detour != physical {
			return ctx
		}
	case "direct-aes-256-gcm":
		if !start || root != "start-layer-aes" || child.Detour != root || child.Server != "127.0.0.1" {
			return ctx
		}
	default:
		return ctx
	}
	return context.WithValue(ctx, routerVPNChildKey{}, routerVPNChild{
		tls: child.TLS, target: child.ServerOptions.Build(), peer: ss.ServerOptions.Build(), detour: child.Detour,
		parent: parent, carrier: carrier,
	})
}

func routerVPNOrderedPeer(ctx context.Context, tag string, o option.Hysteria2OutboundOptions) M.Socksaddr {
	if ctx != nil && ctx.Err() == nil && routerVPNParallelOptions(o) {
		c, ok := ctx.Value(routerVPNChildKey{}).(routerVPNChild)
		if ok && c.carrier == tag && c.parent != "" && c.tls == o.TLS && c.target == o.ServerOptions.Build() && c.detour == o.Detour {
			return c.peer
		}
'''),
    ('''	}
	meta := adapter.ContextFrom(ctx)
	return destination == h.orderedPeer && meta != nil && meta.Outbound == "proxy" &&
		meta.Destination.IsValid() && meta.Destination.Port != 0 &&
		meta.Destination.Port != 53 && meta.Destination.Port != 853
''',
     '''	}
	meta := adapter.ContextFrom(ctx)
	return destination == h.orderedPeer && meta != nil && meta.Outbound == h.orderedParent &&
		meta.Destination.IsValid() && meta.Destination.Port != 0 &&
		meta.Destination.Port != 53 && meta.Destination.Port != 853
'''),
)}}

# Retain the original edge admission and the previous exact prepared graph
# for upgrades. The UDP owner still has its original TLS, mask and dialer.
ISOLATION_PATCH = {'guards': {OUTBOUND: '24f832cd68b11d0ada1f4a3d2da23ce2fba3185f'}, 'patches': {OUTBOUND: (
    ('''	"os"
	"time"
''',
     '''	"os"
	"runtime"
	"time"
'''),
    ('''	var orderedParent string
	if orderedPeer.IsValid() {
		orderedParent = ctx.Value(routerVPNChildKey{}).(routerVPNChild).parent
	}''',
     '''	var orderedParent string
	isolateUDP := !orderedPeer.IsValid()
	if orderedPeer.IsValid() {
		edge := ctx.Value(routerVPNChildKey{}).(routerVPNChild)
		orderedParent, isolateUDP = edge.parent, edge.isolateUDP
	}'''),
    ('''!orderedPeer.IsValid() && !clientOptions.UDPDisabled''',
     '''isolateUDP && !clientOptions.UDPDisabled'''),
    ('''	parent, carrier string
''',
     '''	parent, carrier string
	isolateUDP      bool
'''),
    ('''		parent: parent, carrier: carrier,
''',
     '''		parent: parent, carrier: carrier,
		// Keep this protected Linux pair's UDP and DNS on the original
		// connection. Bulk TCP uses the two existing authenticated slots.
		isolateUDP: runtime.GOOS == "linux" && !start && parent == "proxy" &&
			carrier == routerVPNChildTag && len(graph.Outbounds) == 3 && len(graph.Endpoints) == 0,
'''),
)}}

# Only the one-shot Darwin command registers the measurement uplink.
# Both paths apply the same admission and session policy to the original
# protocol nodes. Normal launchers still require the protected physical owner.
LAB_PATCH = {'guards': {OUTBOUND: '8fb53a2445ede6ef7499e1fc2ddd932f98fda2e0'}, 'patches': {OUTBOUND: (
    ('''func RouterVPNWithStreamEdge(ctx context.Context, graph option.Options, layer, root, parent, carrier string) context.Context {
''',
     '''func RouterVPNWithStreamEdge(ctx context.Context, graph option.Options, layer, root, parent, carrier string) context.Context {
	return routerVPNStreamEdge(ctx, graph, layer, root, parent, carrier, "routervpn-desktop-node-physical")
}

func RouterVPNWithMeasuredStreamEdge(ctx context.Context, graph option.Options, root, parent, carrier string) context.Context {
	if runtime.GOOS != "darwin" {
		return ctx
	}
	return routerVPNStreamEdge(ctx, graph, "off", root, parent, carrier, "routervpn-speed-lab-uplink")
}

func routerVPNStreamEdge(ctx context.Context, graph option.Options, layer, root, parent, carrier, physicalType string) context.Context {
'''),
    ('if found || row.Type != "routervpn-desktop-node-physical" {',
     'if found || row.Type != physicalType {'),
)}}


# A packet stream is assigned to a single authenticated carrier for its
# lifetime. Only distinct UoT associations (such as PQ and its base)
# may run concurrently. The retained desktop policy first validates the
# SIP003 TLS identity and the V2Ray path, independently of tag names.
STREAM_PATCH = {'guards': {OUTBOUND: 'bca8ea8e66c8321dbead4de3b292d491f722b54c'}, 'patches': {OUTBOUND: (
    ('	"github.com/sagernet/sing/service"\n', '	"github.com/sagernet/sing/common/uot"\n	"github.com/sagernet/sing/service"\n'),
    ('	orderedParent string\n}', '	orderedParent string\n	orderedUOT    bool\n}'),
    ('	isolateUDP      bool\n', '	isolateUDP      bool\n	uot             bool\n'),
    ('	var orderedParent string\n', '	var orderedParent string\n	var orderedUOT bool\n'),
    ('		orderedParent, isolateUDP = edge.parent, edge.isolateUDP', '		orderedParent, isolateUDP, orderedUOT = edge.parent, edge.isolateUDP, edge.uot'),
    ('		orderedParent: orderedParent,', '		orderedParent: orderedParent,\n		orderedUOT:    orderedUOT,'),
    ('''	if !found || ss == nil || child == nil || ss.Detour != carrier || ss.Method != "2022-blake3-aes-256-gcm" ||
		ss.Password == "" || ss.ServerPort == 0 || !ss.ServerOptions.Build().IsIP() ||
		ss.Plugin != "" || ss.PluginOptions != "" || ss.Multiplex != nil || ss.UDPOverTCP != nil || ss.Network != "" ||''',
     '''	if !found || ss == nil || child == nil {
		return ctx
	}
	datagram := ss.Server == "127.0.0.1" && ss.Plugin == "v2ray-plugin" && ss.PluginOptions != "" &&
		ss.UDPOverTCP != nil && ss.UDPOverTCP.Enabled && ss.UDPOverTCP.Version == uot.Version
	plain := ss.Plugin == "" && ss.PluginOptions == "" && ss.UDPOverTCP == nil
	if (!datagram && !plain) || ss.Detour != carrier || ss.Method != "2022-blake3-aes-256-gcm" ||
		ss.Password == "" || ss.ServerPort == 0 || !ss.ServerOptions.Build().IsIP() ||
		ss.Multiplex != nil || ss.Network != "" ||'''),
    ('''		// Keep this protected Linux pair's UDP and DNS on the original
		// connection. Bulk TCP uses the two existing authenticated slots.
		isolateUDP: runtime.GOOS == "linux" && !start && parent == "proxy" &&''',
     '''		uot: datagram,
		// Leave DNS and UDP on the original client of a direct pair.
		isolateUDP: (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !start && parent == "proxy" &&'''),
    ('''	return destination == h.orderedPeer && meta != nil && meta.Outbound == h.orderedParent &&
		meta.Destination.IsValid() && meta.Destination.Port != 0 &&''',
     '''	if destination != h.orderedPeer || meta == nil || meta.Outbound != h.orderedParent {
		return false
	}
	if h.orderedUOT {
		return meta.Destination == uot.RequestDestination(uot.Version)
	}
	return meta.Destination.IsValid() && meta.Destination.Port != 0 &&'''),
)}}

# Apply only after the authenticated transport and tunnel checks.
ASSOCIATION_PATCH = {'guards': {OUTBOUND: 'e8c1010b5ca10c6f1ddeeb9ddb68e52aa35db8de'}, 'patches': {OUTBOUND: (
    ('''datagram := ss.Server == "127.0.0.1" && ss.Plugin == "v2ray-plugin" && ss.PluginOptions != "" &&
		ss.UDPOverTCP''',
     '''// Only a node-bound, already admitted stream may use the protected
	// TCP pool. The carrier and UDP request are checked again at dial.
	plugin := ss.Plugin == "v2ray-plugin" && ss.PluginOptions != ""
	datagram := ss.Server == "127.0.0.1" && (plugin || (ss.Plugin == "" && ss.PluginOptions == "")) &&
		ss.UDPOverTCP'''),
    ('''		// Leave DNS and UDP on the original client of a direct pair.
		isolateUDP: (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !start && parent == "proxy" &&
			carrier == routerVPNChildTag && len(graph.Outbounds) == 3 && len(graph.Endpoints) == 0,''',
     '''		// Keep DNS and ordinary datagrams on their original connection.
		// Distinct authenticated v2 associations each keep one TCP slot.
		isolateUDP: (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && !start &&
			(datagram || (parent == "proxy" && carrier == routerVPNChildTag &&
				len(graph.Outbounds) == 3 && len(graph.Endpoints) == 0)),'''),
    )}}


# Upgrade-only shape of the primary that advertised the full receive
# budget at startup. Always restore the protected, adaptive projection.
# Only the exact previous native adapter may be reversed.
PRIMARY_WINDOWS = {'guards': {OUTBOUND: '19e9e8c2483c456c449571e81aff79e0395b2e8f'}, 'patches': {OUTBOUND: (
    ('\tclient, err := hysteria2.NewClient(clientOptions)\n',
     '\trouterVPNPrimaryWindows(tag, options, &clientOptions)\n'
     '\tclient, err := hysteria2.NewClient(clientOptions)\n'),
    ('''func routerVPNParallelTCP(tag string, o option.Hysteria2OutboundOptions) bool {''', '''// The original standalone transport advertises the normal Hysteria2
// windows. Only a verified, directly attached primary may use them.
// Lower packet carriers share a queue and retain their separate credit
// policy. Never replace configured limits or affect UDP session ownership.
func routerVPNPrimaryWindows(tag string, outbound option.Hysteria2OutboundOptions, client *hysteria2.ClientOptions) {
	if !routerVPNParallelTCP(tag, outbound) || outbound.Detour != "routervpn-node-physical-egress" ||
		client.SalamanderPassword == "" || client.GeckoPassword != "" || client.RealmOptions != nil ||
		len(client.ServerPorts) != 0 || client.SendBPS != 0 || client.ReceiveBPS != 0 ||
		client.QUICOptions.StreamReceiveWindow != 0 || client.QUICOptions.ConnectionReceiveWindow != 0 {
		return
	}
	client.QUICOptions.StreamReceiveWindow = hysteria.DefaultStreamReceiveWindow
	client.QUICOptions.ConnectionReceiveWindow = hysteria.DefaultConnReceiveWindow
}

func routerVPNParallelTCP(tag string, o option.Hysteria2OutboundOptions) bool {'''),
)}}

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
    supplied = raw
    if hashlib.sha256(raw).hexdigest() == PRIOR_OPEN:
        raw = OWNER.transform(PRIMARY_WINDOWS, OUTBOUND, raw, reverse=True)
    if hashlib.sha256(raw).hexdigest() == PREPARED:
        raw = OWNER.transform(ASSOCIATION_PATCH, OUTBOUND, raw, reverse=True)
    if hashlib.sha256(raw).hexdigest() == PRIOR_STREAM:
        raw = OWNER.transform(STREAM_PATCH, OUTBOUND, raw, reverse=True)
    if hashlib.sha256(raw).hexdigest() == PRIOR_LAB:
        raw = OWNER.transform(LAB_PATCH, OUTBOUND, raw, reverse=True)
    if hashlib.sha256(raw).hexdigest() == PRIOR_ISOLATED:
        raw = OWNER.transform(ISOLATION_PATCH, OUTBOUND, raw, reverse=True)
    if hashlib.sha256(raw).hexdigest() == PRIOR_EDGE:
        raw = OWNER.transform(EDGE_PATCH, OUTBOUND, raw, reverse=True)
    ordered = hashlib.sha256(raw).hexdigest() == PRIOR_ORDERED
    if hashlib.sha256(raw).hexdigest() == SHARED:
        raw = OWNER.transform(dict(ORDERED_PATCH, patches={OUTBOUND: ORDERED_EDITS[1:]}), OUTBOUND, raw, reverse=True)
    previous = OWNER.transform(ORDERED_PATCH, OUTBOUND, raw, reverse=True) if ordered else raw
    upgrading = hashlib.sha256(previous).hexdigest() == PREVIOUS
    original = OWNER.transform(CORE_PATCH, OUTBOUND, previous, reverse=True) if upgrading else previous
    if hashlib.sha256(original).hexdigest() != ORIGINAL:
        raise ValueError('Unexpected native Hysteria2 outbound source')
    standard = OWNER.transform(CORE_PATCH, OUTBOUND, original)
    if hashlib.sha256(standard).hexdigest() != PREVIOUS:
        raise ValueError('Native Hysteria2 primary policy changed')
    expected = OWNER.transform(ORDERED_PATCH, OUTBOUND, standard)
    if hashlib.sha256(expected).hexdigest() != PRIOR_ORDERED:
        raise ValueError('Native Hysteria2 ordered baseline changed')
    expected = OWNER.transform(EDGE_PATCH, OUTBOUND, expected)
    if hashlib.sha256(expected).hexdigest() != PRIOR_EDGE:
        raise ValueError('Native Hysteria2 carrier baseline changed')
    expected = OWNER.transform(ISOLATION_PATCH, OUTBOUND, expected)
    if hashlib.sha256(expected).hexdigest() != PRIOR_ISOLATED:
        raise ValueError('Native Hysteria2 UDP isolation changed')
    expected = OWNER.transform(LAB_PATCH, OUTBOUND, expected)
    if hashlib.sha256(expected).hexdigest() != PRIOR_LAB:
        raise ValueError('Native Hysteria2 captured edge baseline changed')
    expected = OWNER.transform(STREAM_PATCH, OUTBOUND, expected)
    if hashlib.sha256(expected).hexdigest() != PRIOR_STREAM:
        raise ValueError('Native Hysteria2 verified stream projection changed')
    expected = OWNER.transform(ASSOCIATION_PATCH, OUTBOUND, expected)
    if hashlib.sha256(expected).hexdigest() != PREPARED or prepared and expected != supplied:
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
    # The association change only updated outbound.go. A checkout at the
    # preceding stream revision already has the current ownership helper.
    if hashlib.sha256(before).hexdigest() in (PRIOR_ORDERED, PRIOR_EDGE, PRIOR_ISOLATED, PRIOR_LAB, PRIOR_STREAM, PRIOR_OPEN):
        if hashlib.sha256(old).hexdigest() != HELPER_SHA256:
            raise ValueError('Wrong Hysteria2 ownership helper for this revision')
        OWNER.prepare_existing(spec, vendor/spec['copy'])
        OWNER.verify(vendor, modules=(OWNER.QUIC, spec))
        if path.read_bytes() != before:
            raise ValueError('Hysteria2 outbound changed during upgrade')
        path.write_bytes(expected)
        return True
    if hashlib.sha256(old).hexdigest() != SHARED_HELPER_SHA256:
        raise ValueError('Unexpected previous Hysteria2 flow helper')
    helper.write_bytes(template)
    try:
        OWNER.prepare_existing(spec, vendor/spec['copy'])
        OWNER.verify(vendor, modules=(OWNER.QUIC, spec))
        if path.read_bytes() != before:
            raise ValueError('Hysteria2 outbound changed during upgrade')
        path.write_bytes(expected)
    except BaseException:
        helper.write_bytes(old)
        raise
    return True


def upgrade_stream_modules(vendor, spec, template):
    # The desktop copy has an independently guarded packet dispatcher.
    # Check its complete projection before accepting either helper.
    directory = vendor/OWNER.QUIC['copy']
    try:
        OWNER.prepare_existing(OWNER.QUIC, directory)
    except ValueError:
        # The app may have skipped the preceding credit revision.
        # A partial or modified file never satisfies this full check.
        for prior in (BEFORE_STARVATION, BEFORE_LEAD, BEFORE_REFILL, DRAIN_CREDIT, SLOT_CREDIT, DELAY_CREDIT, FIRST_CREDIT):
            try:
                OWNER.verify_tree(prior, directory)
            except ValueError:
                continue
            OWNER.upgrade_prepared_file(OWNER.QUIC, prior, directory, 'flow_controller_base.go')
            break
        else:
            raise
    helper = owned(vendor, spec['copy'] + '/' + HELPER)
    old = helper.read_bytes()
    if hashlib.sha256(old).hexdigest() in (PRIMARY_HELPER_SHA256, FOUR_SLOT_HELPER_SHA256, SLOTS_HELPER_SHA256, PAIR_HELPER_SHA256):
        helper.write_bytes(template)
        try:
            OWNER.prepare_existing(spec, vendor/spec['copy'])
            OWNER.verify_tree(spec, vendor/spec['copy'])
        except BaseException:
            helper.write_bytes(old)
            raise


def prepare(vendor):
    vendor, path, expected, template, prepared, upgrading = plan(vendor)
    if prepared or upgrading:
        upgrade_stream_modules(vendor, HY2, template)
    if prepared:
        OWNER.prepare_existing(HY2, vendor/HY2['copy'])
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
