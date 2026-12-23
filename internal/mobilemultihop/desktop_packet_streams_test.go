package mobilemultihop

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"router-vpn/internal/nativecomposite"
	"strings"
	"testing"
)

func TestClientPacketStreamRequiresEnrolledReceiver(t *testing.T) {
	const public = "192.0.2.15"
	const host = "192.168.0.20"
	const method = "2022-blake3-aes-256-gcm"
	const port = float64(4417)
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("f", 32)))
	node := strings.Repeat("d", 64)
	encode := func(v any) []byte {
		t.Helper()
		s, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	raw := encode(map[string]any{"inbounds": []any{map[string]any{"type": "tun", "strict_route": true, "auto_route": true}}, "route": map[string]any{"final": "proxy"}, "outbounds": []any{map[string]any{"type": "shadowsocks", "tag": "proxy", "server": public, "server_port": port, "method": method, "password": key}}})
	for _, shape := range []string{"wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq"} {
		for _, carrier := range []string{"hysteria2", "reality-xhttp"} {
			for _, fault := range []string{"", "node", "endpoint", "port", "peer", "target", "password", "method", "missing", "older", "version", "extra", "detour", "owner", "unsupported", "duplicate"} {
				authority := map[string]any{"schema": 2, "node_id": node, "owner_kind": "named-device-native", "owner_image_repository": "ghcr.io/eabusham2/router-vpn-init", "engine_source_image": nativecomposite.SSServiceImage, "engine_version": "1.14.7", "enrollment_id": strings.Repeat("b", 32), "uot_version": 2, "endpoint": public, "port": port, "method": method, "key_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(key))), "source_sha256": fmt.Sprintf("%x", sha256.Sum256(raw))}
				profile := map[string]any{"endpoint": public, "node_kind": "router-vpn", "node_proof_id": node, "router_api": "https://" + host + ":8787", "custom_transports": []any{shape, "shadowsocks", carrier}}
				first := map[string]any{"tag": "proxy", "type": "wireguard", "detour": customUnitTag(1, "proxy"), "peers": []any{map[string]any{"address": host, "port": float64(51820)}}}
				if strings.HasSuffix(shape, "-pq") {
					first["type"] = PQType
					first["mode"] = shape
				} else if shape != "wg" {
					first["type"] = AmneziaType
				}
				middle := map[string]any{"type": "shadowsocks", "tag": customUnitTag(1, "proxy"), "detour": customUnitTag(2, "proxy"), "password": key, "method": method, "server_port": port, "server": "127.0.0.1"}
				last := map[string]any{"tag": customUnitTag(2, "proxy"), "type": carrier}
				if carrier == "reality-xhttp" {
					last["type"] = "routervpn-xray"
					last["mode"] = carrier
					middle["server"] = host
				}
				graph := map[string]any{"endpoints": []any{first}, "outbounds": []any{middle, last}}
				switch fault {
				case "node":
					authority["node_id"] = strings.Repeat("a", 64)
				case "endpoint":
					authority["endpoint"] = "192.0.2.16"
				case "port":
					middle["server_port"] = float64(4418)
				case "peer":
					first["peers"].([]any)[0].(map[string]any)["address"] = public
				case "target":
					middle["server"] = "192.0.2.16"
				case "password":
					middle["password"] = strings.Repeat("b", 32)
				case "method":
					middle["method"] = "other"
				case "older":
					authority["schema"] = 1
				case "version":
					authority["uot_version"] = 1
				case "extra":
					middle["plugin"] = "unexpected"
				case "detour":
					first["detour"] = "other"
				case "owner":
					first["type"] = "shadowsocks"
				case "unsupported":
					last["type"] = "other"
				case "duplicate":
					graph["outbounds"] = []any{middle, middle, last}
				}
				files := map[string][]byte{"sing-box.json": raw, nativecomposite.SSServiceAsset: encode(authority)}
				if fault == "missing" {
					delete(files, nativecomposite.SSServiceAsset)
				}
				custom := customTransportSource{Schema: 1, Units: []customTransportUnit{{Mode: shape, Files: "{}"}, {Mode: "shadowsocks", Files: string(encode(files))}, {Mode: carrier, Files: "{}"}}}
				n := NodeProfile{mode: "custom", profile: profile, inputs: nodeProfileInputs{Mode: "custom", Files: string(encode(map[string][]byte{"custom.json": encode(custom)}))}}
				before := string(encode(graph))
				n.config = before
				if n.clientPacketStreams("unknown", graph) || string(encode(graph)) != before {
					t.Fatal("changed an unsupported client")
				}
				for _, target := range []string{"darwin", "linux", "windows", "android", "ios"} {
					if n.clientPacketStreams(target, graph) != (fault == "") {
						t.Fatal("unexpected result", target, shape, carrier, fault)
					}
					launch := string(encode(graph))
					if target == "android" || target == "ios" {
						got, err := n.MobileCustomLaunchConfig(target)
						if err != nil || got != launch || n.config != before {
							t.Fatal("mobile launch diverged from captured transport", target, shape, carrier, fault, err)
						}
					} else {
						got, err := n.DesktopLaunchGraph(target)
						if err != nil || string(encode(got)) != launch || n.config != before {
							t.Fatal("desktop launch diverged from captured transport", target, shape, carrier, fault, err)
						}
					}
					if fault == "" {
						v, _ := middle["udp_over_tcp"].(map[string]any)
						if v["version"] != float64(2) || v["enabled"] != true {
							t.Fatal("missing connected framing")
						}
						if n.clientPacketStreams(target, graph) {
							t.Fatal("replaced a stream policy")
						}
						delete(middle, "udp_over_tcp")
					}
					if string(encode(graph)) != before {
						t.Fatal("changed other graph fields", target, shape, carrier, fault)
					}
				}
			}
		}
	}
}

func TestDesktopPacketStreamRetainedPairOnlyAfterSelection(t *testing.T) {
	for _, mode := range []string{"wg-pq", "awg2-pq", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg", "split", "max", "naive-h3", "custom"} {
		for _, layer := range []string{"", "off", "aes-256-gcm", "aes-256-gcm+xor-whitening", "direct-aes-256-gcm"} {
			if !DesktopDarwinNodePhysicalGraphSupported(mode, layer) {
				t.Fatalf("paired Mac excluded %s/%s", mode, layer)
			}
		}
		if DesktopDarwinNodePhysicalGraphSupported(mode, "unrecognized") {
			t.Fatal("unknown layer")
		}
	}
	for _, mode := range []string{"", "all", "smart-auto", "xray", "external", "unknown"} {
		if DesktopDarwinNodePhysicalGraphSupported(mode, "off") {
			t.Fatal("unresolved owner", mode)
		}
	}
}
