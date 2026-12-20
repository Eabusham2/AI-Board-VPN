package mobilemultihop

import (
	"encoding/json"
	"testing"
)

func TestLayerFeedbackFollowsActualPacketOwners(t *testing.T) {
	for _, tt := range []struct {
		typ            string
		stream, credit bool
	}{
		{"shadowsocks", true, true}, {"shadowsocks", false, true}, {"hysteria2", false, true}, {"direct", false, false},
	} {
		edge := map[string]any{"tag": "lower", "type": tt.typ}
		if tt.stream {
			edge["udp_over_tcp"] = map[string]any{"enabled": true, "version": 2}
		}
		graph := map[string]any{"route": map[string]string{"final": "proxy"},
			"endpoints": []any{map[string]any{"type": PQType, "mode": "wg-pq", "tag": "proxy", "detour": "lower"}},
			"outbounds": []any{edge}}
		raw, _ := json.Marshal(graph)
		hint := linuxLayerFeedback(string(raw), "wg-pq")
		if (hint.LayeredTCP[0] == "proxy") != tt.credit || (hint.ReadyOwners[0] == "proxy") != tt.stream || hint.PacketStream != tt.stream {
			t.Fatalf("unexpected transport hint for %v: %+v", tt, hint)
		}
		edge["detour"] = "proxy"
		raw, _ = json.Marshal(graph)
		if linuxLayerFeedback(string(raw), "wg-pq") != (LinuxLayerFeedback{}) {
			t.Fatal("retained hints from a cycle")
		}
	}
}

func TestFlowHintsFollowAuthenticatedEdgeAcrossPresets(t *testing.T) {
	for _, tags := range [][2]string{{"routervpn-max-ss", MAXOuterTag}, {"routervpn-custom-1-proxy", "routervpn-custom-2-proxy"}} {
		for _, base := range []string{"wg-pq", "awg2-pq"} {
			middle := map[string]any{
				"type": "shadowsocks", "tag": tags[0], "detour": tags[1],
				"server": "127.0.0.1", "method": "2022-blake3-aes-256-gcm",
				"plugin": "v2ray-plugin", "plugin_opts": "tls;host=tunnel.example;path=/test;mux=0",
				"udp_over_tcp": map[string]any{"enabled": true, "version": 2},
			}
			g := map[string]any{"route": map[string]string{"final": "proxy"},
				"endpoints": []any{map[string]any{"type": PQType, "mode": base, "tag": "proxy", "detour": tags[0]}},
				"outbounds": []any{middle, map[string]any{"type": "hysteria2", "tag": tags[1]}},
			}
			read := func() LinuxLayerFeedback {
				data, err := json.Marshal(g)
				if err != nil {
					t.Fatal(err)
				}
				return linuxLayerFeedback(string(data), base)
			}
			h := read()
			if !h.PacketStream || h.StreamParent != tags[0] || h.StreamCarrier != tags[1] || h.ReadyOwners[0] != "proxy" || h.LayeredTCP[0] != "proxy" {
				t.Fatalf("missing authenticated packet edge %s %v %+v", base, tags, h)
			}
			for k, v := range map[string]any{"server": "192.0.2.1", "method": "other", "plugin": "other", "plugin_opts": "host=tunnel.example;path=/test", "udp_over_tcp": map[string]any{"enabled": true, "version": 1}} {
				prev := middle[k]
				middle[k] = v
				if h := read(); h.StreamParent != "" || h.StreamCarrier != "" {
					t.Fatalf("untrusted edge through %s", k)
				}
				middle[k] = prev
			}
		}
	}
}
