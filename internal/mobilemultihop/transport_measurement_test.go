package mobilemultihop

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestTransportMeasurementKeepsCapturedEndpoints(t *testing.T) {
	files, _ := json.Marshal(map[string]string{"sing-box.json": base64.StdEncoding.EncodeToString([]byte(i2pTestTransport))})
	profile, _ := json.Marshal(map[string]any{"id": "fixture", "node_kind": "router-vpn", "node_proof_id": strings.Repeat("1", 64),
		"endpoint": "192.0.2.15", "api_token": "test", "router_api": "http://192.168.0.20:8787",
		"adguard_ipv4": "192.168.0.20", "dns_mode": "home", "ipv6_mode": "on", "kill_switch_policy": "off", "home_lan_access": true})
	original, err := NewNodeProfile("shadowsocks", string(files), string(profile), "", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := original.LaunchInput()
	if err != nil {
		t.Fatal(err)
	}
	m := TransportMeasurement{Mode: "shadowsocks", Phase: "check", EnrolledHost: "192.0.2.15", Host: "192.168.0.20", Seconds: 4, Streams: 2, Node: raw}
	plan, err := m.MeasurementGraph("darwin")
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Physical) == 0 || plan.Config["inbounds"] != nil || plan.Config["services"] != nil || !strings.Contains(original.Config(), `"type":"tun"`) {
		t.Fatal("bad inbound or source mutated")
	}
	for _, edge := range plan.Physical {
		if edge.Host != "192.0.2.15" || edge.Port != 8388 {
			t.Fatal("peer substitution")
		}
	}
	for _, change := range []func(*TransportMeasurement){
		func(v *TransportMeasurement) { v.Mode = "wg" },
		func(v *TransportMeasurement) { v.EnrolledHost = v.Host },
		func(v *TransportMeasurement) { v.Host = "127.0.0.1" },
		func(v *TransportMeasurement) { v.Host = "169.254.169.254" },
		func(v *TransportMeasurement) { v.Node += "x" },
		func(v *TransportMeasurement) { v.Phase = "speed" },
	} {
		other := m
		change(&other)
		if _, err := other.MeasurementGraph("darwin"); err == nil {
			t.Fatal("accepted unsafe measurement")
		}
	}
}
