package mobilemultihop

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCustomPacketRootFitsActualEntry(t *testing.T) {
	for _, row := range []struct {
		ip              string
		outer, expected float64
		reject          bool
	}{
		{"192.0.2.1", 1400, 1328, false}, {"192.0.2.1", 1360, 1296, false}, {"2001:db8::1", 1360, 1280, false}, {"2001:db8::1", 1344, 1420, true}, {"192.0.2.1", 1500, 1420, false},
	} {
		for _, profile := range []map[string]any{{}, {"mtu_policy": "auto"}, {"mtu_policy": "default"}, {"mtu_policy": "fixed", "manual_mtu": float64(1420)}, {"mtu_policy": "manual", "manual_mtu": float64(1420)}, {"jumbo_tun": true}} {
			root := map[string]any{"tag": "proxy", "type": "wireguard", "mtu": float64(1420), "peers": []any{map[string]any{"address": row.ip, "port": float64(51820)}}, "private_key": "test-only", "detour": customUnitTag(1, "proxy")}
			next := map[string]any{"tag": root["detour"], "type": AmneziaType, "mtu": row.outer, "persistent_keepalive": float64(12)}
			graph := map[string]any{"endpoints": []any{root, next}}
			prior, _ := json.Marshal(graph)
			adjust := len(profile) == 0 || profile["mtu_policy"] == "auto"
			expected := float64(1420)
			if adjust {
				expected = row.expected
			}
			for repeat := 0; repeat < 2; repeat++ {
				err := fitCustomPacketRoot(graph, profile)
				if (err != nil) != (adjust && row.reject) || root["mtu"] != expected {
					t.Fatalf("outer %.0f, policy %v: got %v error %v", row.outer, profile, root["mtu"], err)
				}
			}
			root["mtu"] = float64(1420)
			after, _ := json.Marshal(graph)
			if !reflect.DeepEqual(prior, after) {
				t.Fatal("packet identity, carrier or other settings changed")
			}
		}
	}
}
func TestCustomPacketRootOnlyDirectPacketEdge(t *testing.T) {
	root := map[string]any{"tag": "proxy", "type": "wireguard", "mtu": float64(1420), "detour": "routervpn-custom-1-proxy"}
	other := map[string]any{"tag": root["detour"], "type": "shadowsocks", "mtu": float64(1320)}
	g := map[string]any{"endpoints": []any{root, other}}
	if e := fitCustomPacketRoot(g, nil); e != nil || root["mtu"] != float64(1420) {
		t.Fatal("proxy treated as packet envelope")
	}
	other["type"] = "wireguard"
	if e := fitCustomPacketRoot(g, nil); e == nil {
		t.Fatal("unverified data envelope accepted")
	}
	root["detour"] = "routervpn-custom-2-proxy"
	if e := fitCustomPacketRoot(g, nil); e != nil || root["mtu"] != float64(1420) {
		t.Fatal("bypassed an intermediate carrier")
	}
}
