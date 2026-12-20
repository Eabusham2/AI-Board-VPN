package mobilemultihop

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const i2pTestTransport = `{
	"inbounds":[{"type":"tun","tag":"tun-in","auto_route":true,"strict_route":true,"address":["172.29.94.1/30"],"mtu":1380}],
	"route":{"final":"proxy","rules":[{"protocol":"dns","action":"hijack-dns"}]},
	"outbounds":[{"tag":"proxy","type":"shadowsocks","server":"192.0.2.15","server_port":8388,"method":"2022-blake3-aes-256-gcm","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]
}`

func TestI2PWebDesktop(t *testing.T) {
	assets, _ := json.Marshal(map[string]string{"sing-box.json": base64.StdEncoding.EncodeToString([]byte(i2pTestTransport))})
	profile := map[string]any{"id": "fixture", "node_kind": "router-vpn", "node_proof_id": strings.Repeat("1", 64),
		"endpoint": "192.0.2.15", "api_token": "test", "router_api": "http://192.168.0.20:8787",
		"adguard_ipv4": "192.168.0.20", "dns_mode": "home", "ipv6_mode": "on", "kill_switch_policy": "on-connect"}
	for _, enabled := range []bool{false, true} {
		if enabled {
			profile["i2p_web"] = true
		}
		raw, _ := json.Marshal(profile)
		node, err := NewNodeProfile("shadowsocks", string(assets), string(raw), "", "")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(node.Config(), "routervpn-i2p-web") != enabled {
			t.Fatal("unexpected listener state")
		}
		for _, os := range []string{"linux", "darwin", "windows"} {
			policy, err := NewDesktopNodePolicy(node, strings.Repeat("2", 32), os)
			if err != nil {
				t.Fatalf("%s enabled=%t: %v", os, enabled, err)
			}
			_, _, capture, err := ReadDesktopPhysicalPolicy(policy)
			if err != nil || capture.I2PWeb != enabled || capture.SOCKSUtility {
				t.Fatalf("%s lost the web proxy policy: %v", os, err)
			}
		}
		if enabled {
			if _, err := MobileI2PWebConfig(node.Config()); err != nil {
				t.Fatalf("reusing a compiled paired listener: %v", err)
			}
			for _, replacement := range [][2]string{{"127.0.0.1", "0.0.0.0"}, {"10.77.0.1", "192.0.2.2"}, {"4444", "4445"}} {
				if ValidateNodePredecessor("shadowsocks", string(raw), strings.ReplaceAll(node.Config(), replacement[0], replacement[1])) == nil {
					t.Fatalf("accepted altered listener %s", replacement[1])
				}
			}
		}
	}
}

func TestI2PWebOptIn(t *testing.T) {
	graph := map[string]any{"inbounds": []any{
		map[string]any{"type": "tun", "tag": "tun-in"}, nodeI2PWebInbound(),
	}}
	for _, profile := range []map[string]any{
		{"node_kind": "router-vpn"},
		{"node_kind": "router-vpn", "i2p_web": "true"},
		{"node_kind": "external", "i2p_web": true},
		{"node_kind": "router-vpn", "i2p_web": true, "socks_enabled": true},
		{"node_kind": "router-vpn", "i2p_web": true, "multihop_enabled": true},
		{"node_kind": "router-vpn", "i2p_web": true, "split_tunnel_mode": "exclude"},
	} {
		if _, err := nodeTUNWithSOCKSUtility(graph, profile); err == nil {
			t.Fatalf("incompatible profile retained the proxy: %v", profile)
		}
	}
}

func TestI2PWebMobile(t *testing.T) {
	config, err := MobileI2PWebConfig(i2pTestTransport)
	if err != nil {
		t.Fatal(err)
	}
	var graph, before map[string]any
	if json.Unmarshal([]byte(config), &graph) != nil || json.Unmarshal([]byte(i2pTestTransport), &before) != nil {
		t.Fatal("invalid graph")
	}
	rows := graph["inbounds"].([]any)
	if len(rows) != 2 || !reflect.DeepEqual(rows[0], nodeI2PWebInbound()) || !reflect.DeepEqual(graph["outbounds"], before["outbounds"]) {
		t.Fatal("web proxy changed the VPN transport")
	}
	http := rows[1].(map[string]any)["platform"].(map[string]any)["http_proxy"].(map[string]any)
	if http["enabled"] != true || http["server"] != "127.0.0.1" || http["server_port"] != float64(4444) {
		t.Fatal("wrong VPN web proxy")
	}
	rules := graph["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 2 || rules[0].(map[string]any)["outbound"] != "proxy" || rules[1].(map[string]any)["action"] != "hijack-dns" {
		t.Fatal("incorrect routing or DNS")
	}
	for _, bad := range []string{config, strings.Replace(i2pTestTransport, "shadowsocks", "direct", 1),
		strings.Replace(i2pTestTransport, "tun-in", "routervpn-i2p-web", 1),
		strings.Replace(i2pTestTransport, `"final":"proxy"`, `"final":"direct"`, 1)} {
		if _, err := MobileI2PWebConfig(bad); err == nil {
			t.Fatal("accepted duplicate, conflicting or bypass graph")
		}
	}
}
