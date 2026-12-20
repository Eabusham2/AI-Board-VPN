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
