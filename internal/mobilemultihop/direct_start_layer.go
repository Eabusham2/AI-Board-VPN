package mobilemultihop

import (
	"encoding/json"
	"errors"
	"strings"

	"router-vpn/internal/applexray"
	"router-vpn/internal/common"
	"router-vpn/internal/nativecomposite"
)

var directLayerError = errors.New("direct AES requires the original paired endpoint, device credential and authenticated service path")

// The source is the same paired credential asset as the legacy SS2022
// option. It must never insert an SS proxy when direct AES is selected.
func directSeedSource(start string, profile map[string]any) (map[string]any, error) {
	encoded, err := CompileProxyEntry(start, "shadowsocks")
	var source map[string]any
	if err != nil || json.Unmarshal([]byte(encoded), &source) != nil ||
		len(source) != 6 || source["method"] != NativeStartLayerMethod || source["server"] != profile["endpoint"] {
		return nil, directLayerError
	}
	return source, nil
}

func selectDirectAES(source map[string]any, port float64) error {
	if len(source) != 6 || source["type"] != "shadowsocks" || source["method"] != NativeStartLayerMethod || !common.ValidDirectAESSeed(source["password"]) {
		return errors.New("direct AES requires one canonical 32-byte device seed")
	}
	source["type"], source["method"], source["server_port"] = common.DirectAESOutbound, common.DirectAESMethod, port
	return nil
}

// Recheck the paired lower on graph import, before granting it a socket.
// Neither a caller-supplied detour nor an arbitrary resolver is a valid field.
func validDirectLower(node, profile map[string]any) bool {
	port, err := CapturedStartLayerPort(profile)
	return err == nil && profile["start_layer"] == common.StartLayerDirectAES256GCM &&
		len(node) == 6 && node["type"] == common.DirectAESOutbound &&
		(node["tag"] == NativeStartLayerTag || node["tag"] == nativecomposite.StartTag) &&
		node["method"] == common.DirectAESMethod && common.ValidDirectAESSeed(node["password"]) &&
		node["server_port"] == port && wireGuardServerIP(predecessorText(node, "server")) && node["server"] == profile["endpoint"]
}

func (p *externalPredecessor) validateDirectFamily(profile map[string]any) error {
	api, err := privateAPI(predecessorText(profile, "router_api"))
	if err != nil || p.finalTag != "proxy" || !wireGuardServerIP(predecessorText(profile, "endpoint")) {
		return directLayerError
	}
	node := predecessorText(profile, "node_proof_id")
	if p.final["type"] == nativecomposite.Type {
		plan, err := nativecomposite.Extract(p.graph, predecessorText(p.final, "mode"), node, common.StartLayerDirectAES256GCM, p.finalTag, nativecomposite.SourcePrefix, "")
		if err != nil || plan["udp"].(map[string]any)["server"] != api.Hostname() || !validDirectLower(p.nodes[nativecomposite.StartTag], profile) {
			return directLayerError
		}
		return nil
	}
	// The native SS2022 proxy and the complete MAX chain already have one
	// authenticated AES owner for every lane. Keep its original key chain.
	if p.final["type"] == "shadowsocks" {
		if p.final["detour"] != nil || p.final["plugin"] != nil || p.final["method"] != NativeStartLayerMethod || p.final["server"] != profile["endpoint"] {
			return directLayerError
		}
		for _, part := range strings.Split(predecessorText(p.final, "password"), ":") {
			if !common.ValidDirectAESSeed(part) {
				return directLayerError
			}
		}
		return nil
	}
	if p.nodes[MAXOuterTag] != nil || p.nodes[MAXShadowsocksTag] != nil {
		outer := p.nodes[MAXOuterTag]
		host := predecessorText(outer, "server")
		if outer["type"] == applexray.Type {
			plan, err := applexray.Prepare("reality-xhttp", []byte(predecessorText(outer, "config_json")))
			if err != nil {
				return directLayerError
			}
			host = plan.ServerHost
		}
		if host != profile["endpoint"] {
			return directLayerError
		}
		// The caller also validates the full mandatory MAX chain.
		return nil
	}
	if p.final["detour"] != NativeStartLayerTag || !validDirectLower(p.nodes[NativeStartLayerTag], profile) {
		return directLayerError
	}
	switch p.final["type"] {
	case "wireguard", AmneziaType, PQType:
		peers, ok := p.final["peers"].([]any)
		if !ok || len(peers) != 1 {
			return directLayerError
		}
		peer, ok := peers[0].(map[string]any)
		if !ok || peer["address"] != api.Hostname() {
			return directLayerError
		}
	case applexray.Type:
		plan, err := applexray.Prepare(predecessorText(p.final, "mode"), []byte(predecessorText(p.final, "config_json")))
		if err != nil || plan.ServerHost != api.Hostname() {
			return directLayerError
		}
	case "hysteria2", "naive":
		if p.final["server"] != "127.0.0.1" {
			return directLayerError
		}
	default:
		return directLayerError
	}
	return nil
}
