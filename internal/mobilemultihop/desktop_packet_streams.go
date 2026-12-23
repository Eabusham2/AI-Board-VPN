package mobilemultihop

import (
	"encoding/json"
	"net/netip"
)

// A captured SS2022 service can carry its adjacent packet peer over a
// connected v2 datagram stream. Apply this only inside a second encrypted
// carrier on the same node. The physical peer, each layer's key, and each
// relay's destination are unchanged. No preference comes from graph tags.
func (n *NodeProfile) clientPacketStreams(target string, graph map[string]any) bool {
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
	if e != nil || len(modes) < 3 {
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
	for i := 1; i+1 < len(modes); i++ {
		if modes[i] != "shadowsocks" || (modes[i+1] != "reality-xhttp" && modes[i+1] != "hysteria2") || !customNamedSS(original.Units[i], n.profile) {
			continue
		}
		first, middle, last := customUnitTag(i-1, "proxy"), customUnitTag(i, "proxy"), customUnitTag(i+1, "proxy")
		ep, ss, outer := rows[first], rows[middle], rows[last]
		if ep == nil || ss == nil || outer == nil || ep["detour"] != middle || ss["detour"] != last {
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
		if modes[i+1] == "hysteria2" {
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
