package mobilemultihop

import (
	"encoding/json"
	"net/netip"
)

// Only a local, independently captured two-hop node can change the
// transport on the physical socket. The paired SS service has already
// proved its TCP and v2 support. Replace exactly one UDP tuple with the
// corresponding TCP tuple. Never open both, or include a tunnel peer.
func projectDirectPacketOwner(c *NodeDesktopCapture, ss, ep map[string]any, host netip.Addr) bool {
	if c == nil || c.Mode != "custom" || c.FinalTag != "proxy" || !c.UDPAvailable ||
		(c.StartLayer != "" && c.StartLayer != "off") || (c.KillSwitchPolicy != "always" && c.KillSwitchPolicy != "on-connect") ||
		len(c.PhysicalRoots) != 1 || ss["detour"] != nil || ss["tag"] != customUnitTag(1, "proxy") ||
		ss["type"] != "shadowsocks" || !externalPort(ss["server_port"]) || ep["tag"] != "proxy" || ep["detour"] != ss["tag"] {
		return false
	}
	inner, _ := ep["peers"].([]any)
	if len(inner) != 1 {
		return false
	}
	peer, _ := inner[0].(map[string]any)
	if peer["address"] != host.String() || !externalPort(peer["port"]) || peer["port"] == float64(53) || peer["port"] == float64(853) || peer["port"] == ss["server_port"] {
		return false
	}
	if ep["type"] == PQType {
		pq, _ := ep["pq"].(map[string]any)
		to, e := netip.ParseAddrPort(predecessorText(pq, "endpoint"))
		if e != nil || to.Addr() != host || to.Port() == 0 || to.Port() == 53 || to.Port() == 853 || float64(to.Port()) == ss["server_port"] || float64(to.Port()) == peer["port"] {
			return false
		}
	}
	root := &c.PhysicalRoots[0]
	if root.Tag != ss["tag"] || root.Family != "outbounds" || root.Type != "shadowsocks" || root.DynamicSOCKSUDP || root.SOCKSControl != nil ||
		root.ConfigSHA256 != desktopExternalObjectDigest(ss) || len(root.Destinations) != 1 || len(root.Networks) != 1 || root.Networks[0] != "udp" {
		return false
	}
	dst := root.Destinations[0]
	ip, err := netip.ParseAddr(dst.Host)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || dst.Host != ss["server"] || dst.Port < 1024 || float64(dst.Port) != ss["server_port"] || dst.Network != "udp" {
		return false
	}
	// The public enrollment and the private Router API are separate
	// authorities. A private enrollment must have precisely its original
	// private exception before that one tuple can be replaced.
	if ip.IsPrivate() {
		if ip != host || len(c.PrivateDestinations) != 1 || c.PrivateDestinations[0] != dst {
			return false
		}
	} else if len(c.PrivateDestinations) != 0 {
		return false
	}
	dst.Network = "tcp"
	root.Networks = []string{"tcp"}
	root.Destinations = []PhysicalEgress{dst}
	if ip.IsPrivate() {
		c.PrivateDestinations = []PhysicalEgress{dst}
	}
	return true
}

// A captured SS2022 service can carry its adjacent packet peer over a
// connected v2 datagram stream. A nested carrier uses its own socket.
// A direct carrier also requires the sealed physical capture. The physical peer, each layer's key, and each
// relay's destination are unchanged. No preference comes from graph tags.
func (n *NodeProfile) clientPacketStreams(target string, graph map[string]any) bool {
	return n.projectPacketStreams(target, graph, nil)
}

func (n *NodeProfile) projectPacketStreams(target string, graph map[string]any, capture *NodeDesktopCapture) bool {
	switch target {
	case "darwin", "linux", "windows", "android", "ios":
	default:
		return false
	}
	if n == nil || n.mode != "custom" || n.inputs.Mode != n.mode || n.profile == nil {
		return false
	}
	if split := predecessorText(n.profile, "split_tunnel_mode"); split != "" && split != "off" {
		return false
	}
	modes, e := customTransportOrder(n.profile)
	direct := e == nil && target == "linux" && capture != nil && len(modes) == 2 && modes[1] == "shadowsocks" && predecessorText(n.profile, "endpoint") != ""
	if e != nil || len(modes) < 3 && !direct {
		return false
	}
	assets, e := nodeProfileAssets(n.inputs.Files)
	if e != nil {
		return false
	}
	defer func() {
		for _, v := range assets {
			clear(v)
		}
	}()
	original, e := readCustomTransportSource(assets, n.profile)
	if e != nil {
		return false
	}
	api, e := privateAPI(predecessorText(n.profile, "router_api"))
	if e != nil {
		return false
	}
	host, e := netip.ParseAddr(api.Hostname())
	if e != nil || !host.Is4() || !host.IsPrivate() {
		return false
	}
	rows := map[string]map[string]any{}
	for _, family := range []string{"endpoints", "outbounds"} {
		items, _ := graph[family].([]any)
		for _, item := range items {
			r, _ := item.(map[string]any)
			tag := predecessorText(r, "tag")
			if tag == "" || rows[tag] != nil {
				return false
			}
			rows[tag] = r
		}
	}
	applied := false
	for i := 1; i < len(modes) && (direct || i+1 < len(modes)); i++ {
		if modes[i] != "shadowsocks" || (!direct && modes[i+1] != "reality-xhttp" && modes[i+1] != "hysteria2") || !customNamedSS(original.Units[i], n.profile) {
			continue
		}
		first, middle, last := customUnitTag(i-1, "proxy"), customUnitTag(i, "proxy"), customUnitTag(i+1, "proxy")
		ep, ss, outer := rows[first], rows[middle], rows[last]
		if ep == nil || ss == nil || ep["detour"] != middle || !direct && (outer == nil || ss["detour"] != last) {
			continue
		}
		switch modes[i-1] {
		case "wg":
			if ep["type"] != "wireguard" {
				continue
			}
		case "awg2-fast", "awg2-strong":
			if ep["type"] != AmneziaType {
				continue
			}
		case "wg-pq", "awg2-pq":
			if ep["type"] != PQType || ep["mode"] != modes[i-1] {
				continue
			}
		default:
			continue
		}
		peers, _ := ep["peers"].([]any)
		if len(peers) != 1 {
			continue
		}
		peer, _ := peers[0].(map[string]any)
		if peer["address"] != host.String() || !externalPort(peer["port"]) {
			continue
		}
		if direct {
			if ss["server"] != n.profile["endpoint"] || ss["detour"] != nil || len(rows) != 2 {
				return false
			}
		} else if modes[i+1] == "hysteria2" {
			if outer["type"] != "hysteria2" || ss["server"] != "127.0.0.1" {
				continue
			}
		} else if outer["type"] != "routervpn-xray" || outer["mode"] != "reality-xhttp" || ss["server"] != host.String() {
			continue
		}
		if ss["type"] != "shadowsocks" || ss["method"] != "2022-blake3-aes-256-gcm" || ss["plugin"] != nil || ss["plugin_opts"] != nil || ss["udp_over_tcp"] != nil || ss["multiplex"] != nil || ss["network"] != nil || ss["domain_resolver"] != nil {
			continue
		}
		raw, e := CompileProxyEntry(original.Units[i].Files, "shadowsocks")
		var source map[string]any
		if e != nil || exactJSON([]byte(raw), &source, 4<<20) != nil || ss["password"] != source["password"] || ss["server_port"] != source["server_port"] || ss["method"] != source["method"] || source["server"] != n.profile["endpoint"] {
			continue
		}
		if direct && !projectDirectPacketOwner(capture, ss, ep, host) {
			return false
		}
		ss["udp_over_tcp"] = map[string]any{"enabled": true, "version": float64(2)}
		applied = true
	}
	return applied
}

// MobileCustomLaunchConfig projects the same verified packet path as the
// desktop launchers. Keep the captured source byte-for-byte unchanged when
// this node has no eligible transition.
func (n *NodeProfile) MobileCustomLaunchConfig(target string) (string, error) {
	if n == nil || n.mode != "custom" || (target != "android" && target != "ios") {
		return "", desktopNodePolicyError
	}
	var graph map[string]any
	if exactJSON([]byte(n.config), &graph, 4<<20) != nil || graph == nil {
		return "", desktopNodePolicyError
	}
	if !n.clientPacketStreams(target, graph) {
		return n.config, nil
	}
	projected, err := json.Marshal(graph)
	if err != nil {
		return "", err
	}
	return string(projected), nil
}

// Derive packet sizing and bounded batch eligibility from the same edge as
// the launch, without modifying the saved transport source or policy.
func (n *NodeProfile) desktopLaunchFeedback(first, target string, fixed int) LinuxLayerFeedback {
	projected := n.config
	if n.mode == "custom" {
		var graph map[string]any
		if exactJSON([]byte(n.config), &graph, 4<<20) == nil && n.clientPacketStreams(target, graph) {
			data, err := json.Marshal(graph)
			if err != nil {
				return LinuxLayerFeedback{}
			}
			projected = string(data)
		}
	}
	copy := *n
	copy.config = projected
	return copy.desktopPacketHints(linuxLayerFeedback(projected, first), fixed)
}
