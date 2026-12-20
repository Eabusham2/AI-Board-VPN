package mobilemultihop

import (
	"router-vpn/internal/awgpolicy"
	"router-vpn/internal/mobilemtu"
)

// PacketTCPHint applies only to a new TCP dial owned by this endpoint. A
// smaller segment avoids carrying a single TCP packet in two UDP fragments.
// Never change the TUN, forwarded IP packets, handshake or stored MTU.
type PacketTCPHint struct {
	Tag         string
	PacketBytes int
}

func (n *NodeProfile) desktopPacketHints(h LinuxLayerFeedback, fixed int) LinuxLayerFeedback {
	if n == nil || n.profile == nil || fixed != 0 || h.LayeredTCP[0] == "" {
		return h
	}
	policy, err := externalOptionalString(n.profile, "mtu_policy")
	jumbo, jerr := externalJumboPreference(n.profile)
	if err != nil || jerr != nil || jumbo || policy != "" && policy != "auto" {
		return h
	}
	var graph map[string]any
	if exactJSON([]byte(n.config), &graph, 4<<20) != nil {
		return h
	}
	rows := make(map[string]map[string]any)
	for _, group := range []string{"endpoints", "outbounds"} {
		entries, _ := graph[group].([]any)
		for _, entry := range entries {
			node, _ := entry.(map[string]any)
			tag, _ := node["tag"].(string)
			if tag == "" || rows[tag] != nil {
				return h
			}
			rows[tag] = node
		}
	}
	for i, tag := range h.LayeredTCP {
		if tag == "" {
			break
		}
		if budget := endpointSegmentBytes(tag, rows); budget != 0 {
			h.SegmentHints[i] = PacketTCPHint{Tag: tag, PacketBytes: budget}
		}
	}
	return h
}

func endpointSegmentBytes(tag string, rows map[string]map[string]any) int {
	captured := rows[tag]
	mtu, err := mtuNumber(captured["mtu"])
	if err != nil || mtu < 1280 || mtu > 9000 {
		return 0
	}
	endpoint := captured
	if captured["type"] == PQType {
		base, e := nodePQBase(captured, predecessorText(captured, "mode"))
		if e != nil {
			return 0
		}
		// Calculation only. Keep the active PQ owner intact.
		base["detour"] = captured["detour"]
		endpoint = base
	}
	next, _ := captured["detour"].(string)
	for depth := 0; depth < len(rows) && next != ""; depth++ {
		row := rows[next]
		if row == nil || row["tag"] != next {
			return 0
		}
		switch row["type"] {
		case "shadowsocks":
			if row["plugin"] != nil || row["udp_over_tcp"] != nil {
				return 0
			}
			outer, _ := row["detour"].(string)
			if outer == "" {
				envelope, check := awgpolicy.PhysicalSSPacketEnvelope(endpoint, rows, next)
				if check != nil {
					return 0
				}
				limit, check := envelope.Capacity(mobilemtu.AutoPacketCeiling, mtu, false)
				if check == nil && limit < mtu {
					return limit
				}
				return 0
			}
			next = outer
		case "hysteria2":
			envelope, check := awgpolicy.CapturedHysteriaPacketEnvelope(endpoint, rows, next)
			if check != nil {
				return 0
			}
			limit := envelope.UnfragmentedPacketBytes()
			if limit > 0 && limit < mtu {
				return limit
			}
			return 0
		default:
			// UoT and other stream transports already own their framing.
			return 0
		}
	}
	return 0
}
