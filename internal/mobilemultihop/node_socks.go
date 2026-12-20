package mobilemultihop

import (
	"errors"
	"reflect"
)

const NodeSOCKSUtilityTag = "routervpn-socks-utility"
const NodeSOCKSUtilityPort = 1080

func nodeSOCKSUtilityRequested(profile map[string]any) (bool, error) {
	raw, present := profile["socks_enabled"]
	if !present {
		return false, nil
	}
	enabled, ok := raw.(bool)
	if !ok {
		return false, errors.New("private SOCKS5 utility selection must be a boolean")
	}
	if enabled {
		mode, typed := profile["split_tunnel_mode"].(string)
		if profile["split_tunnel_mode"] != nil && !typed || mode != "" && mode != "off" {
			return false, errors.New("private SOCKS5 utility requires application split routing off")
		}
		multihop, typed := profile["multihop_enabled"].(bool)
		if profile["multihop_enabled"] != nil && !typed || multihop {
			return false, errors.New("private SOCKS5 utility requires a single paired node with Multihop off")
		}
	}
	return enabled, nil
}

func nodeSOCKSUtilityInbound() map[string]any {
	return map[string]any{"type": "socks", "tag": NodeSOCKSUtilityTag, "listen": "127.0.0.1", "listen_port": float64(NodeSOCKSUtilityPort)}
}

// Stock SOCKS UDP associations can change destinations after initial routing.
// Until a per-destination policy owner exists, this local utility carries TCP;
// the ordinary TUN's UDP lanes retain their original complete native paths.
func nodeSOCKSUtilityUDPRejectRule() map[string]any {
	return map[string]any{"inbound": []any{NodeSOCKSUtilityTag}, "network": "udp", "action": "reject"}
}

// Unlike the OS TUN, SOCKS can request loopback or link-local destinations as
// data. They must never become the remote node's local services, even when
// ordinary home-LAN access is allowed. Mapped addresses are rejected rather
// than granting a second interpretation of an IPv4 special destination.
func nodeSOCKSUtilitySpecialRejectRule() map[string]any {
	return map[string]any{"inbound": []any{NodeSOCKSUtilityTag}, "ip_cidr": []any{
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
	}, "action": "reject"}
}

func nodeSOCKSUtilityResolveRule(profile map[string]any) (map[string]any, error) {
	ipv6, _, err := externalDevicePolicy(profile)
	if err != nil {
		return nil, err
	}
	rule := map[string]any{"inbound": []any{NodeSOCKSUtilityTag}, "action": "resolve", "server": ExternalDNSTag}
	if ipv6 == "off" {
		rule["strategy"] = "ipv4_only"
	}
	return rule, nil
}

// The optional utility is another ingress to the same full-device policy. It
// has no outbound, resolver, transport credential or physical socket authority.
func nodeSOCKSUtilityPolicyTags(profile map[string]any, tunTag any) ([]any, error) {
	enabled, err := nodeSOCKSUtilityRequested(profile)
	if err != nil {
		return nil, err
	}
	tags := []any{tunTag}
	if enabled {
		tags = append(tags, NodeSOCKSUtilityTag)
	}
	return tags, nil
}

// Only the exact constructor-owned loopback listener can accompany the TUN.
// Off cannot retain a dormant listener, and imported source graphs cannot add
// listeners by claiming a familiar tag.
func nodeTUNWithSOCKSUtility(graph, profile map[string]any) (map[string]any, error) {
	i2p, valid := profile["i2p_web"].(bool)
	if profile["i2p_web"] != nil && !valid {
		return nil, errors.New("I2P web selection must be a boolean")
	}
	if i2p {
		split := profile["split_tunnel_mode"]
		multi := profile["multihop_enabled"]
		if profile["node_kind"] != "router-vpn" || profile["external"] != nil || profile["multihop_nodes"] != nil ||
			(multi != nil && multi != false) || profile["socks_enabled"] == true || (split != nil && split != "" && split != "off") {
			return nil, errors.New("I2P web requires one paired VPN with SOCKS5 and per-app routing off")
		}
	}
	enabled, err := nodeSOCKSUtilityRequested(profile)
	if err != nil {
		return nil, err
	}
	rows, ok := graph["inbounds"].([]any)
	count := 1
	if enabled || i2p {
		count++
	}
	if !ok || len(rows) != count {
		return nil, errors.New("native node lost its exact TUN and local listener selection")
	}
	tun, ok := rows[0].(map[string]any)
	if !ok || tun["type"] != "tun" || tun["tag"] == NodeSOCKSUtilityTag {
		return nil, errors.New("private SOCKS5 utility cannot replace the full-device TUN")
	}
	if enabled && !reflect.DeepEqual(rows[1], nodeSOCKSUtilityInbound()) {
		return nil, errors.New("private SOCKS5 utility requires its owned 127.0.0.1:1080 listener")
	}
	if i2p && (tun["tag"] == nodeI2PWebTag || !reflect.DeepEqual(rows[1], nodeI2PWebInbound())) {
		return nil, errors.New("I2P web requires its fixed loopback listener and paired board destination")
	}
	return tun, nil
}
