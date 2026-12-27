package mobilemtu

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func mtuPairedGraph(carrier string) (map[string]any, map[string]any, map[string]any, map[string]any) {
	ep := map[string]any{"type": "routervpn-pq", "mode": "wg-pq", "tag": "proxy", "mtu": 1420, "detour": "routervpn-custom-1-proxy", "peers": []any{map[string]any{"address": "10.21.3.1", "port": 21820}}}
	ss := map[string]any{"type": "shadowsocks", "tag": "routervpn-custom-1-proxy", "method": "2022-blake3-aes-256-gcm", "server": "192.0.2.9", "server_port": 22000, "password": base64.StdEncoding.EncodeToString(make([]byte, 32)), "udp_over_tcp": map[string]any{"enabled": true, "version": 2}}
	root := map[string]any{"type": "routervpn-desktop-node-physical", "tag": "routervpn-node-physical-egress"}
	last := root
	if carrier != "physical" {
		last = map[string]any{"type": carrier, "tag": "routervpn-custom-2-proxy", "detour": root["tag"]}
		ss["server"] = "127.0.0.1"
		if carrier == "routervpn-xray" {
			last["mode"] = "reality-xhttp"
			ss["server"] = "10.21.3.1"
		}
	}
	ss["detour"] = last["tag"]
	tail := []any{ss}
	if carrier != "physical" {
		tail = append(tail, last)
	}
	tail = append(tail, root)
	graph := map[string]any{"inbounds": []any{map[string]any{"type": "tun", "tag": "tun-in", "mtu": 1280, "strict_route": true, "auto_route": true}}, "endpoints": []any{ep}, "outbounds": tail, "route": map[string]any{"final": "proxy"}}
	return graph, ep, ss, last
}
func mtuPlanJSON(t *testing.T, graph map[string]any) string {
	t.Helper()
	b, err := json.Marshal(graph)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func TestCustomFramedPacketSizing(t *testing.T) {
	for _, kind := range []string{"physical", "hysteria2", "routervpn-xray"} {
		for _, endpoint := range []string{"wireguard", "routervpn-pq"} {
			t.Run(kind+"/"+endpoint, func(t *testing.T) {
				graph, ep, ss, _ := mtuPairedGraph(kind)
				if endpoint == "wireguard" {
					ep["type"] = endpoint
					delete(ep, "mode")
				}
				raw := mtuPlanJSON(t, graph)
				p, err := NewPlan(raw, 1280)
				if err != nil {
					t.Fatalf("connected stream lost packet sizes: %v", err)
				}
				if p.Ceiling != 1420 {
					t.Fatalf("lost declared endpoint ceiling %d", p.Ceiling)
				}
				seen := map[int]bool{}
				for _, size := range p.Candidates(9000) {
					if size < 1280 || size > 1420 || seen[size] {
						t.Fatal("unusable sample", size)
					}
					seen[size] = true
					text, err := p.Config(size)
					if err != nil {
						t.Fatal(err)
					}
					var next map[string]any
					if json.Unmarshal([]byte(text), &next) != nil {
						t.Fatal("invalid projection")
					}
					next["inbounds"].([]any)[0].(map[string]any)["mtu"] = 1280
					if mtuPlanJSON(t, next) != raw {
						t.Fatal("changed peer, packet MTU, stream or other input")
					}
					if renewed, e := NewPlan(text, size); e != nil || renewed.Ceiling != p.Ceiling {
						t.Fatal("sizing changed during interface replacement", e)
					}
				}
				if !seen[1280] || !seen[1420] || len(seen) < 3 {
					t.Fatal("missing legal probe sizes", seen)
				}
				if _, err = p.Config(1421); err == nil {
					t.Fatal("probe exceeded endpoint")
				}
				if kind == "physical" {
					delete(ss, "udp_over_tcp")
					ordinary, e := NewPlan(mtuPlanJSON(t, graph), 1280)
					if e != nil || ordinary.Ceiling != 1376 {
						t.Fatal("raw UDP budget changed", e)
					}
				}
			})
		}
	}
}
func TestCustomFramedPacketBoundaries(t *testing.T) {
	for _, v := range []string{"key", "cipher", "server", "control", "port", "dns", "transport", "hidden", "mixed", "missing version", "legacy", "fractional", "extra", "oversize", "redirect", "recursive", "nonliteral", "name", "entry", "detached", "foreign-egress", "competing-detour"} {
		t.Run(v, func(t *testing.T) {
			g, ep, ss, tail := mtuPairedGraph("physical")
			switch v {
			case "key":
				ss["password"] = "wrong"
			case "cipher":
				ss["method"] = "aes-128-gcm"
			case "server":
				ss["server"] = "127.0.0.1"
			case "control":
				ss["server"] = "10.21.3.2"
			case "port":
				ss["server_port"] = 0
			case "dns":
				ep["peers"].([]any)[0].(map[string]any)["port"] = 53
			case "transport":
				ss["network"] = "udp"
			case "hidden":
				ss["plugin_opts"] = "invalid"
			case "mixed":
				ss["multiplex"] = map[string]any{"enabled": true}
			case "missing version":
				delete(ss["udp_over_tcp"].(map[string]any), "version")
			case "legacy":
				ss["udp_over_tcp"].(map[string]any)["version"] = 1
			case "fractional":
				ss["udp_over_tcp"].(map[string]any)["version"] = 2.25
			case "extra":
				ss["udp_over_tcp"].(map[string]any)["other"] = true
			case "oversize":
				ep["mtu"] = 9001
			case "redirect":
				ss["detour"] = "proxy"
			case "recursive":
				ss["detour"] = ss["tag"]
			case "nonliteral":
				ss["server"] = "unowned.invalid"
			case "name":
				ss["tag"] = "routervpn-custom-2-proxy"
				ep["detour"] = ss["tag"]
			case "entry":
				g, _, ss, _ = mtuPairedGraph("hysteria2")
				ss["server"] = "10.21.3.1"
			case "detached":
				delete(ss, "detour")
			case "foreign-egress":
				tail["type"] = "direct"
			case "competing-detour":
				g, _, _, tail = mtuPairedGraph("routervpn-xray")
				tail["mode"] = "reality-vision"
			}
			if _, err := NewPlan(mtuPlanJSON(t, g), 1280); err == nil {
				t.Fatal("accepted unowned packet stream")
			}
		})
	}
}

// A lower stream deeper in the chain cannot erase the overhead of a
// different packet layer closer to the TUN.
func TestCustomInnerStreamPreservesOuterBounds(t *testing.T) {
	g, ep, ss, last := mtuPairedGraph("hysteria2")
	original := ss["tag"].(string)
	ep["tag"] = original
	ep["detour"] = "routervpn-custom-2-proxy"
	ss["tag"] = ep["detour"]
	ss["detour"] = "routervpn-custom-3-proxy"
	last["tag"] = ss["detour"]
	higher := map[string]any{"type": "shadowsocks", "tag": "proxy", "detour": original, "server": "10.20.1.1", "server_port": 4455, "method": ss["method"], "password": ss["password"]}
	g["outbounds"] = append(g["outbounds"].([]any), higher)
	plan, err := NewPlan(mtuPlanJSON(t, g), 1280)
	if err != nil || plan.Ceiling >= 1420 || plan.Ceiling <= 1280 {
		t.Fatal("did not preserve the actual outer overhead", err)
	}
	higher["detour"] = "proxy"
	if _, err = NewPlan(mtuPlanJSON(t, g), 1280); err == nil {
		t.Fatal("recursive graph acquired an MTU bound")
	}
}
