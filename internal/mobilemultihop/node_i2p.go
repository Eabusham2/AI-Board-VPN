package mobilemultihop

import (
	"encoding/json"
	"errors"
	"reflect"

	"router-vpn/internal/applexray"
	"router-vpn/internal/nativecomposite"
)

const nodeI2PWebTag = "routervpn-i2p-web"

// Forward proxy protocol bytes unchanged over the paired final transport.
// In particular .i2p names never enter the VPN's DNS resolve rules.
func nodeI2PWebInbound() map[string]any {
	return map[string]any{
		"type": "direct", "tag": nodeI2PWebTag, "network": "tcp",
		"listen": "127.0.0.1", "listen_port": float64(4444),
		"override_address": "10.77.0.1", "override_port": float64(4444),
	}
}

// MobileI2PWebConfig runs after the paired transport compiler. Never take a
// listener, proxy server or destination from the UI or an imported profile.
// The local inbound carries HTTP proxy bytes, including CONNECT, over the
// same encrypted final transport as the VPN.
func MobileI2PWebConfig(config string) (string, error) {
	bad := errors.New("I2P web requires one paired VPN with its original protected transport")
	var graph map[string]any
	if exactJSON([]byte(config), &graph, 4<<20) != nil {
		return "", bad
	}
	route, _ := graph["route"].(map[string]any)
	ins, _ := graph["inbounds"].([]any)
	if route["final"] != "proxy" || len(ins) < 1 || len(ins) > 2 {
		return "", bad
	}
	tun, _ := ins[0].(map[string]any)
	if tun["type"] != "tun" || tun["auto_route"] != true || tun["platform"] != nil || tun["tag"] == nodeI2PWebTag {
		return "", bad
	}
	// The ordered CUSTOM compiler may have already attached the exact same
	// private listener. Reject other listeners instead of replacing them.
	if len(ins) == 2 && !reflect.DeepEqual(ins[1], nodeI2PWebInbound()) {
		return "", bad
	}
	finalCount := 0
	for _, family := range []string{"endpoints", "outbounds"} {
		nodes, _ := graph[family].([]any)
		for _, value := range nodes {
			node, _ := value.(map[string]any)
			if node["tag"] != "proxy" {
				continue
			}
			switch node["type"] {
			case "wireguard", AmneziaType, PQType, "shadowsocks", "routervpn-aes-xor", "hysteria2", "naive", applexray.Type, nativecomposite.Type:
				finalCount++
			default:
				return "", bad
			}
		}
	}
	rules, ok := route["rules"].([]any)
	if finalCount != 1 || (!ok && route["rules"] != nil) {
		return "", bad
	}
	// Match only our fixed TCP forward, before possible LAN or DNS rules.
	route["rules"] = append([]any{map[string]any{"inbound": []any{nodeI2PWebTag}, "action": "route", "outbound": "proxy"}}, rules...)
	tun["platform"] = map[string]any{"http_proxy": map[string]any{
		"enabled": true, "server": "127.0.0.1", "server_port": 4444,
	}}
	// The inbound manager starts listeners in order. A port collision must
	// abort before the OS tunnel advertises a proxy somebody else owns.
	graph["inbounds"] = []any{nodeI2PWebInbound(), tun}
	raw, err := json.Marshal(graph)
	if err != nil || len(raw) > 4<<20 {
		return "", bad
	}
	return string(raw), nil
}
