package mobilemultihop

import "router-vpn/internal/common"

// DesktopLinuxNodePhysicalGraphSupported is the retained Linux host's bounded
// composition shared with the retained macOS owner. WireGuard, AWG2 Fast/Strong,
// Shadowsocks, Hysteria2, ss-v2ray, Naive H2 and the three REALITY families retain
// Off, direct AES, authenticated SS2022 AES or its whitened ciphertext.
// Hysteria2 keeps its final QUIC/TLS identity and UDP detour.
// ss-v2ray retains its independent SS2022/TLS/WebSocket TCP and HY2 UDP lanes.
// Naive H2 keeps authenticated TLS/H2 and UoT-v2 over its captured TCP lower.
// REALITY keeps its complete VLESS/Vision, PQ or XHTTP source and TCP lower.
// Other compositions have separate gates.
func DesktopLinuxNodePhysicalGraphSupported(mode, startLayer string) bool {
	if mode != "custom" && mode != "shadowsocks" && mode != "hysteria2" && mode != "wg" && mode != "awg2-fast" && mode != "awg2-strong" && mode != "ss-v2ray" && mode != "naive-h2" && mode != "reality-vision" && mode != "reality-pq-vision" && mode != "reality-xhttp" {
		return false
	}
	return startLayer == "" || startLayer == "off" || startLayer == "aes-256-gcm" || startLayer == "aes-256-gcm+xor-whitening" || startLayer == common.StartLayerDirectAES256GCM
}

// A paired Mac uses the same captured UDP owner for native H3 as for
// Hysteria2. H3 keeps the original authenticated UoT-v2 data and DNS path.
// Linux retains its own checks for H3 with and without a kill switch.
func DesktopDarwinNodePhysicalGraphSupported(mode, layer string) bool {
	if mode == "naive-h3" {
		return DesktopNodePhysicalGraphSupported(mode, layer)
	}
	return DesktopLinuxNodePhysicalGraphSupported(mode, layer)
}

// Every already-supported protected native graph uses the installed Linux
// controller's retained owner. SMART can then move from PQ, H3 or composite
// winners to their simpler successors under the same journal and guardian.
// The graph compiler still validates every layer and physical destination.
func DesktopLinuxRetainedNodeGraphSupported(mode, layer, protection string) bool {
	if DesktopLinuxNodePhysicalGraphSupported(mode, layer) {
		return true
	}
	return (protection == "on-connect" || protection == "always") &&
		DesktopNodePhysicalGraphSupported(mode, layer)
}

// DesktopNodePhysicalGraphSupported identifies the graph families admitted by
// the native owned-socket composition. It is a capability gate, not a profile
// constructor: callers still validate the sealed policy and complete Box.
// Broader raw modes remain in the product catalog while their native lower
// composition is proved; they must never be relabeled as one of these graphs.
func DesktopNodePhysicalGraphSupported(mode, startLayer string) bool {
	if startLayer != "" && startLayer != "off" && startLayer != "aes-256-gcm" && startLayer != "aes-256-gcm+xor-whitening" && startLayer != common.StartLayerDirectAES256GCM {
		return false
	}
	switch mode {
	case "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg":
		return true
	case "wg-pq", "awg2-pq":
		return true
	case "custom", "wg", "awg2-fast", "awg2-strong", "shadowsocks", "hysteria2", "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "split", "max", "ss-v2ray":
		return true
	default:
		return false
	}
}
