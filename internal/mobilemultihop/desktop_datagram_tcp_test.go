package mobilemultihop

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestDesktopPacketTCPFitsTheAuthenticatedCarrier(t *testing.T) {
	wg := map[string]any{"type": "wireguard", "tag": "proxy", "detour": "ss", "mtu": 1420,
		"peers": []any{map[string]any{"address": "10.0.0.1", "port": 51820}}}
	ss := map[string]any{"tag": "ss", "type": "shadowsocks", "method": "2022-blake3-aes-256-gcm", "password": base64.StdEncoding.EncodeToString(make([]byte, 32)), "server": "198.51.100.1", "server_port": 4400}
	hy := map[string]any{"tag": "hy", "type": "hysteria2", "server": "198.51.100.1", "server_port": 4500}
	n := &NodeProfile{profile: map[string]any{"mtu_policy": "auto"}}
	hints := func(fixed int) PacketTCPHint {
		data, e := json.Marshal(map[string]any{"route": map[string]string{"final": "proxy"}, "outbounds": []any{ss, hy}, "endpoints": []any{wg}})
		if e != nil {
			t.Fatal(e)
		}
		n.config = string(data)
		got := n.desktopPacketHints(linuxLayerFeedback(n.config, "wg"), fixed)
		if n.config != string(data) {
			t.Fatal("changed saved graph")
		}
		return got.SegmentHints[0]
	}
	must := func(want int) {
		t.Helper()
		v := hints(0)
		if v.PacketBytes != want || (want != 0) != (v.Tag == "proxy") {
			t.Fatalf("packet hint %+v, want %d", v, want)
		}
	}
	must(1376)
	if hints(1280).PacketBytes != 0 {
		t.Fatal("device fixed MTU ignored")
	}
	for _, p := range []string{"manual", "fixed", "default", "unknown"} {
		n.profile["mtu_policy"] = p
		must(0)
	}
	n.profile["mtu_policy"] = "auto"
	n.profile["jumbo_tun"] = true
	must(0)
	delete(n.profile, "jumbo_tun")
	wg["mtu"] = 1360
	must(0)
	wg["mtu"] = 1420
	ss["detour"] = "hy"
	must(1040)
	ss["udp_over_tcp"] = map[string]any{"enabled": true, "version": 2}
	must(0)
	delete(ss, "udp_over_tcp")
	ss["plugin"] = "v2ray-plugin"
	must(0)
	delete(ss, "plugin")
	ss["detour"] = "missing"
	must(0)
	ss["detour"] = "ss"
	must(0)
	ss["detour"] = "hy"
	ss["password"] = "not a key"
	must(0)
	wg["detour"] = "hy"
	must(1104)
	wg["detour"] = ""
	must(0)
}
