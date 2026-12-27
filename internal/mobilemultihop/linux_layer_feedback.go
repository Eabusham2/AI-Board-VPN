package mobilemultihop

import (
	"encoding/json"
	"net/netip"
	"router-vpn/internal/common"
	"router-vpn/internal/nativecomposite"
	"router-vpn/internal/nativesip003"
)

// LinuxLayerFeedback describes performance hints on the selected application path.
// It never authorizes a network dial, changes the layer order, or selects a peer.
type LinuxLayerFeedback struct {
	PacketExit       bool
	DatagramRoot     string
	PacketStream     bool
	ReadyOwners      [common.CustomTransportMaximum]string
	LayeredTCP       [common.CustomTransportMaximum]string
	DirectPacketMode string
	SegmentHints     [common.CustomTransportMaximum]PacketTCPHint
	StreamParent     string
	StreamCarrier    string
}

type linuxLayer struct {
	Tag           string          `json:"tag"`
	Type          string          `json:"type"`
	Mode          string          `json:"mode"`
	Detour        string          `json:"detour"`
	QUIC          bool            `json:"quic"`
	TCP           string          `json:"tcp"`
	UDP           string          `json:"udp"`
	Method        string          `json:"method"`
	Server        string          `json:"server"`
	Plugin        string          `json:"plugin"`
	PluginOptions string          `json:"plugin_opts"`
	Multiplex     json.RawMessage `json:"multiplex"`
	UDPOverTCP    *struct {
		Enabled bool `json:"enabled"`
		Version int  `json:"version"`
	} `json:"udp_over_tcp"`
}

// Use the original sealed node only. The desktop graph can also contain
// imported proxies or a platform dialer. Neither can authorize a hint by tag.
func (p *DesktopNodePolicy) LinuxLayerFeedbackFor(sealed string) LinuxLayerFeedback {
	return p.desktopLayerFeedbackFor(sealed, "linux")
}

func (p *DesktopNodePolicy) DarwinLayerFeedbackFor(sealed string) LinuxLayerFeedback {
	return p.desktopLayerFeedbackFor(sealed, "darwin")
}

func (p *DesktopNodePolicy) desktopLayerFeedbackFor(sealed, target string) LinuxLayerFeedback {
	raw, meta, capture, err := p.ReadValidated()
	if err != nil || raw != sealed || meta.TargetOS != target || meta.Mode != capture.Mode ||
		(meta.KillSwitchPolicy != "on-connect" && meta.KillSwitchPolicy != "always" && meta.KillSwitchPolicy != "off") ||
		meta.AppTCP || meta.FinalTag != "proxy" || len(capture.PhysicalRoots) == 0 || p.original == nil {
		return LinuxLayerFeedback{}
	}
	// Fast and Strong use the same endpoint type. Only the captured unit can
	// distinguish them, since all padding and header options are user specific.
	first := p.original.mode
	if order, ok := p.original.profile["custom_transports"].([]any); p.original.mode == "custom" && ok && len(order) > 0 {
		first, _ = order[0].(string)
	}
	// For a direct captured v2 stream the selected reliable carrier
	// already owns packet segmentation. Use the validated runtime graph
	// instead of rebuilding the raw input and applying a UDP-only hint.
	if target == "linux" && meta.Mode == "custom" && len(capture.PhysicalRoots) == 1 {
		r := capture.PhysicalRoots[0]
		if r.Type == "shadowsocks" && len(r.Networks) == 1 && r.Networks[0] == "tcp" {
			if hint := linuxLayerFeedback(sealed, first); hint.PacketExit && hint.PacketStream && hint.ReadyOwners[0] == meta.FinalTag {
				return hint
			}
		}
	}
	return p.original.desktopLaunchFeedback(first, target, meta.DeviceFixedMTU)
}

// LinuxPhysicalTransportFor returns the transport that actually owns the
// physical leg. A CUSTOM chain retains its original, validated unit order.
// The caller must still match the exact physical root and destination.
func (p *DesktopNodePolicy) LinuxPhysicalTransportFor(sealed string) string {
	raw, meta, capture, err := p.ReadValidated()
	if err != nil || raw != sealed || meta.TargetOS != "linux" || meta.Mode != capture.Mode ||
		meta.FinalTag != "proxy" || p.original == nil || len(capture.PhysicalRoots) == 0 {
		return ""
	}
	if meta.Mode != "custom" {
		return meta.Mode
	}
	units, err := customTransportOrder(p.original.profile)
	if err != nil || len(units) == 0 {
		return ""
	}
	return units[len(units)-1]
}

// LinuxReadyQUICPeer permits the same protected reader when a QUIC
// carrier is reached through a composite or a nested packet graph. The
// caller supplies the single, already authorized pressure peer. A TCP
// sibling cannot extend the grant to a second datagram destination.
func LinuxReadyQUICPeer(transport string, roots []ExternalDesktopPhysicalRoot, peer netip.AddrPort) bool {
	if !peer.IsValid() || !peer.Addr().IsGlobalUnicast() || peer.Addr().Is4In6() || peer.Addr().Zone() != "" ||
		peer.Port() == 0 || peer.Port() == 53 || peer.Port() == 853 {
		return false
	}
	want := "hysteria2"
	switch transport {
	case "naive-h3":
		want = "naive"
	case "hysteria2", "max-quic-wg", "max-quic-awg", "max", "split", "ss-v2ray":
	default:
		return false
	}
	found := false
	for _, root := range roots {
		if root.Family != "outbounds" || root.Tag == "" || root.DynamicSOCKSUDP || root.SOCKSControl != nil || len(root.Destinations) == 0 {
			return false
		}
		for _, dst := range root.Destinations {
			if dst.Network == "tcp" {
				continue
			}
			if found || root.Type != want || dst.Network != "udp" || dst.Port != int(peer.Port()) || dst.Host != peer.Addr().String() {
				return false
			}
			found = true
		}
	}
	return found
}

func linuxLayerFeedback(config, first string) LinuxLayerFeedback {
	var g struct {
		Route struct {
			Final string `json:"final"`
		} `json:"route"`
		Endpoints []linuxLayer `json:"endpoints"`
		Outbounds []linuxLayer `json:"outbounds"`
	}
	if json.Unmarshal([]byte(config), &g) != nil || g.Route.Final == "" || len(g.Endpoints) > 32 || len(g.Outbounds) > 32 {
		return LinuxLayerFeedback{}
	}
	nodes := make(map[string]linuxLayer, len(g.Endpoints)+len(g.Outbounds))
	for _, items := range [][]linuxLayer{g.Endpoints, g.Outbounds} {
		for _, n := range items {
			if _, seen := nodes[n.Tag]; seen || n.Tag == "" {
				return LinuxLayerFeedback{}
			}
			nodes[n.Tag] = n
		}
	}
	n, ok := nodes[g.Route.Final]
	if !ok {
		return LinuxLayerFeedback{}
	}
	var hints LinuxLayerFeedback
	// The interface can offer ECN to forwarded application packets. A
	// packet carrier below a terminating proxy does not own the inner TCP.
	switch n.Type {
	case "wireguard", AmneziaType:
		hints.PacketExit = true
	case PQType:
		if !IsPQMode(n.Mode) {
			return LinuxLayerFeedback{}
		}
		hints.PacketExit = true
	}
	ready, layered := 0, 0
	packet := false // Begin at the application's TCP side of the graph.
	for i := 0; ; i++ {
		if i >= len(nodes) {
			return LinuxLayerFeedback{}
		}
		next := n.Detour
		switch n.Type {
		case nativecomposite.Type:
			if packet {
				next = n.UDP
			} else {
				next = n.TCP
			}
			if next == "" {
				return LinuxLayerFeedback{}
			}
		case "wireguard", AmneziaType, PQType:
			packet = true
			// Any packet endpoint on the validated path can use its adjacent
			// physical Shadowsocks reader. Keep streams, multiplexed,
			// and further nested carriers independent of this hint.
			if raw, found := nodes[next]; found && next != "" && next != "proxy" &&
				(n.Type != PQType || IsPQMode(n.Mode)) && raw.Type == "shadowsocks" && raw.Detour == "" &&
				raw.Method == "2022-blake3-aes-256-gcm" && raw.Plugin == "" &&
				raw.PluginOptions == "" && raw.UDPOverTCP == nil && raw.Multiplex == nil {
				hints.DatagramRoot = next
			}
			// Apply round-trip feedback to the packet owner's own TCP
			// connections, including UDP Shadowsocks and custom carriers.
			// Fast frame I/O below remains restricted to connected UoT.
			switch nodes[next].Type {
			case "shadowsocks", "naive", "hysteria2", "routervpn-xray", nativecomposite.Type:
				if layered >= len(hints.LayeredTCP) {
					return LinuxLayerFeedback{}
				}
				hints.LayeredTCP[layered] = n.Tag
				layered++
			}
			// A nested packet endpoint can use the same authenticated
			// SS2022 writer even when an earlier proxy owns the app TCP
			// connection. Only the adjacent endpoint owns this batch.
			if lower, ok := nodes[next]; ok && lower.Type == "shadowsocks" &&
				lower.UDPOverTCP != nil && lower.UDPOverTCP.Enabled && lower.UDPOverTCP.Version == 2 {
				if ready >= len(hints.ReadyOwners) {
					return LinuxLayerFeedback{}
				}
				hints.ReadyOwners[ready] = n.Tag
				ready++
			}
			if i == 0 && next != "" && nodes[next].Type == common.DirectAESOutbound && nodes[next].Detour == "" {
				switch n.Type {
				case "wireguard":
					hints.DirectPacketMode = "wg"
				case PQType:
					hints.DirectPacketMode = n.Mode
				case AmneziaType:
					if first == "awg2-fast" || first == "awg2-strong" {
						hints.DirectPacketMode = first
					}
				}
			}
		case "shadowsocks", "naive":
			versioned := n.UDPOverTCP != nil && n.UDPOverTCP.Enabled && n.UDPOverTCP.Version == 2
			// Keep every packet of an association on its original stream.
			// A separate handshake or independent flow may use the other
			// protected session on this exact SS2022 + WebSocket edge.
			connected := packet && versioned && n.Server == "127.0.0.1" &&
				n.Method == "2022-blake3-aes-256-gcm" && n.Plugin == "v2ray-plugin" &&
				nativesip003.ValidateTLSOptions(n.PluginOptions) == nil
			if packet && versioned {
				hints.PacketStream = hints.PacketExit
				packet = false
			}
			if n.Type == "naive" {
				packet = n.QUIC
			}
			paired := versioned && n.Server == "127.0.0.1" && n.Method == "2022-blake3-aes-256-gcm" &&
				n.Plugin == "" && n.PluginOptions == ""
			if n.Type == "shadowsocks" && !packet && (connected || paired || !versioned) && next != "" && nodes[next].Type == "hysteria2" {
				hints.StreamParent = n.Tag
				hints.StreamCarrier = next
			}
		case "hysteria2":
			packet = true
		case "routervpn-xray":
			packet = false
		}
		if next == "" {
			break
		}
		child, exists := nodes[next]
		if !exists {
			return LinuxLayerFeedback{}
		}
		n = child
	}
	return hints
}
