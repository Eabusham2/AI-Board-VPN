package mobilemultihop

import (
	"encoding/json"
	"net/netip"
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

func TestPhysicalShadowsocksOwnerAdmission(t *testing.T) {
	for _, mode := range []string{"wg-pq", "awg2-pq", "wireguard", AmneziaType} {
		ep := map[string]any{"type": mode, "tag": "proxy", "detour": "inner"}
		if IsPQMode(mode) {
			ep["type"] = PQType
			ep["mode"] = mode
		}
		mid := map[string]any{"tag": "inner", "type": "shadowsocks", "method": "2022-blake3-aes-256-gcm"}
		graph := map[string]any{"route": map[string]string{"final": "proxy"}, "endpoints": []any{ep}, "outbounds": []any{mid}}
		read := func() LinuxLayerFeedback {
			raw, _ := json.Marshal(graph)
			return linuxLayerFeedback(string(raw), "custom")
		}
		if h := read(); h.DatagramRoot != "inner" || h.PacketStream || !h.PacketExit {
			t.Fatalf("missing physical edge for %s: %+v", mode, h)
		}
		for k, v := range map[string]any{"method": "other", "plugin": "v2ray-plugin", "plugin_opts": "tls", "udp_over_tcp": map[string]any{"enabled": true, "version": 2}, "detour": "missing", "multiplex": map[string]any{"enabled": true}} {
			old, present := mid[k]
			mid[k] = v
			if read().DatagramRoot != "" {
				t.Fatalf("unexpected physical grant on %s through %s", mode, k)
			}
			if present {
				mid[k] = old
			} else {
				delete(mid, k)
			}
		}
		ep["tag"] = "unit"
		pre := map[string]any{"type": "routervpn-xray", "tag": "proxy", "detour": "unit"}
		graph["outbounds"] = []any{mid, pre}
		if h := read(); h.DatagramRoot != "inner" || h.PacketExit {
			t.Fatal("missing raw physical edge after a separate proxy")
		}
		ep["type"] = "naive"
		if read().DatagramRoot != "" {
			t.Fatal("no packet endpoint")
		}
	}
}

func TestReadyQUICCarrierUsesTheSolePhysicalDatagram(t *testing.T) {
	for _, ip := range []string{"192.168.2.17", "2001:db8::1"} {
		peer := netip.AddrPortFrom(netip.MustParseAddr(ip), 443)
		dst := PhysicalEgress{Host: ip, Port: 443, Network: "udp"}
		tcp := ExternalDesktopPhysicalRoot{Family: "outbounds", Tag: "other", Type: "shadowsocks", Destinations: []PhysicalEgress{{Host: ip, Network: "tcp", Port: 443}}}
		for _, mode := range []string{"hysteria2", "max-quic-wg", "max-quic-awg", "split", "ss-v2ray", "max", "naive-h3"} {
			typ := "hysteria2"
			if mode == "naive-h3" {
				typ = "naive"
			}
			carrier := ExternalDesktopPhysicalRoot{Family: "outbounds", Type: typ, Tag: "carrier", Destinations: []PhysicalEgress{dst}}
			for _, roots := range [][]ExternalDesktopPhysicalRoot{{carrier}, {tcp, carrier}, {carrier, tcp}} {
				if !LinuxReadyQUICPeer(mode, roots, peer) {
					t.Fatalf("%s lost the authenticated carrier", mode)
				}
				for _, bad := range []string{"naive-h2", "wg-pq", "awg2-pq", "max-tls-awg", "custom", "unknown"} {
					if LinuxReadyQUICPeer(bad, roots, peer) {
						t.Fatalf("ineligible mode %s", bad)
					}
				}
			}
			if LinuxReadyQUICPeer(mode, []ExternalDesktopPhysicalRoot{carrier, carrier}, peer) {
				t.Fatal("accepted redundant peer")
			}
			for _, port := range []uint16{0, 53, 853, 8400} {
				if LinuxReadyQUICPeer(mode, []ExternalDesktopPhysicalRoot{carrier}, netip.AddrPortFrom(peer.Addr(), port)) {
					t.Fatal("wrong tuple")
				}
			}
			for _, change := range []func(*ExternalDesktopPhysicalRoot){
				func(r *ExternalDesktopPhysicalRoot) { r.DynamicSOCKSUDP = true },
				func(r *ExternalDesktopPhysicalRoot) { r.SOCKSControl = &dst },
				func(r *ExternalDesktopPhysicalRoot) { r.Type = "shadowsocks" },
				func(r *ExternalDesktopPhysicalRoot) { r.Family = "endpoints" },
				func(r *ExternalDesktopPhysicalRoot) { r.Tag = "" },
				func(r *ExternalDesktopPhysicalRoot) { r.Destinations = nil },
				func(r *ExternalDesktopPhysicalRoot) { r.Destinations = []PhysicalEgress{dst, dst} },
				func(r *ExternalDesktopPhysicalRoot) {
					r.Destinations = []PhysicalEgress{{Host: "other.invalid", Network: "udp", Port: 443}}
				},
			} {
				test := carrier
				change(&test)
				if LinuxReadyQUICPeer(mode, []ExternalDesktopPhysicalRoot{tcp, test}, peer) {
					t.Fatalf("%s admitted another owner", mode)
				}
			}
		}
	}
}
