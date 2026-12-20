package mobilemtu

import (
	"runtime"
	"slices"
	"testing"
)

func TestDesktopAlignedProbeStaysInEnvelope(t *testing.T) {
	for _, test := range []struct {
		peer      string
		mtu, goal int
	}{
		{"192.0.2.2", 1500, 1440},
		{"192.0.2.2", 1420, 1408},
		{"2001:db8::3", 1500, 1408},
		{"192.0.2.2", 1280, 1280},
	} {
		endpoint := map[string]any{"type": "wireguard", "tag": "proxy", "mtu": test.mtu, "peers": []any{map[string]any{"address": test.peer, "port": 51820}}}
		graph := map[string]any{
			"inbounds":  []any{map[string]any{"type": "tun", "tag": "tun-in", "address": []string{"172.29.94.1/30"}, "auto_route": true, "strict_route": true, "mtu": 1280}},
			"outbounds": []any{}, "endpoints": []any{endpoint},
			"route": map[string]any{"final": "proxy"},
		}
		config := encoded(graph)
		plan, err := NewPlan(config, 1280)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
			if plan.packetProbe != test.goal || !slices.Contains(plan.Candidates(0), test.goal) {
				t.Fatalf("absent probe %d with ceiling %d", test.goal, test.mtu)
			}
			if len(plan.Candidates(0)) > MaxCandidates {
				t.Fatal("candidate budget grew")
			}
		}
		fixed, err := NewDeviceFixedPlan(config, 1280)
		if err != nil || fixed.packetProbe != 0 {
			t.Fatal("fixed path changed")
		}
		endpoint["detour"] = "another-hop"
		if desktopAlignedProbe(endpoint, 1500) != 0 {
			t.Fatal("probed across unidentified carrier")
		}
	}
}
