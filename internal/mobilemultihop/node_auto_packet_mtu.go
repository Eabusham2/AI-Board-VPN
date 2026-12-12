package mobilemultihop

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"

	"router-vpn/internal/awgpolicy"
	"router-vpn/internal/common"
	"router-vpn/internal/mobilemtu"
)

// This is a configuration bound relative to the same captured bare path, not
// a physical-MTU observation or authority to replace the original profile.
type nodeAutoPacketBudget struct {
	Source           string `json:"source"`
	Applied          bool   `json:"applied"`
	Reason           string `json:"reason"`
	OriginalMTU      int    `json:"original_mtu"`
	EndpointMTU      int    `json:"endpoint_mtu"`
	BareMaxBytes     int    `json:"bare_max_bytes"`
	WrappedDataBytes int    `json:"wrapped_data_bytes"`
	WrappedControl   int    `json:"wrapped_control_bytes"`
}

func nodeConservativeAutoPacketMTU(profile map[string]any, bare, wrapped string) (string, *nodeAutoPacketBudget, error) {
	policy, err := externalOptionalString(profile, "mtu_policy")
	if err != nil {
		return "", nil, err
	}
	jumbo, err := externalJumboPreference(profile)
	if err != nil {
		return "", nil, err
	}
	// Manual/Fixed/Default/Jumbo must retain their exact existing bytes.
	if jumbo || policy != "" && policy != "auto" {
		return wrapped, nil, nil
	}
	bad := errors.New("Auto packet envelope lost its captured original endpoint")
	var original, graph map[string]any
	if exactJSON([]byte(bare), &original, 4<<20) != nil || exactJSON([]byte(wrapped), &graph, 4<<20) != nil {
		return "", nil, bad
	}
	endpoint := func(g map[string]any) (map[string]any, bool) {
		rows, ok := g["endpoints"].([]any)
		if !ok || len(rows) != 1 {
			return nil, false
		}
		e, ok := rows[0].(map[string]any)
		return e, ok && e["tag"] == "proxy" && (e["type"] == "wireguard" || e["type"] == AmneziaType || e["type"] == PQType && profile["start_layer"] == common.StartLayerDirectAES256GCM)
	}
	before, ok := endpoint(original)
	if !ok {
		return "", nil, bad
	}
	after, ok := endpoint(graph)
	if !ok || before["type"] != after["type"] || before["detour"] != nil || after["detour"] != NativeStartLayerTag {
		return "", nil, bad
	}
	requested, err := mtuNumber(before["mtu"])
	if err != nil || after["mtu"] != before["mtu"] {
		return "", nil, bad
	}
	// PQ keeps both its negotiating endpoint and the underlying packet
	// owner. Compare the keys and unchanged port separately, then project
	// temporary base copies only for the existing envelope arithmetic.
	target := after
	if before["type"] == PQType {
		mode := predecessorText(before, "mode")
		originalPQ, _ := before["pq"].(map[string]any)
		wrappedPQ, _ := after["pq"].(map[string]any)
		_, port, err := net.SplitHostPort(predecessorText(originalPQ, "endpoint"))
		_, wrappedPort, wrappedErr := net.SplitHostPort(predecessorText(wrappedPQ, "endpoint"))
		if err != nil || wrappedErr != nil || port != wrappedPort || before["node_id"] != after["node_id"] {
			return "", nil, bad
		}
		comparison := predecessorCopy(wrappedPQ)
		comparison["endpoint"] = originalPQ["endpoint"]
		if !reflect.DeepEqual(originalPQ, comparison) {
			return "", nil, bad
		}
		before, err = nodePQBase(before, mode)
		after, wrappedErr = nodePQBase(after, mode)
		if err != nil || wrappedErr != nil {
			return "", nil, bad
		}
	}
	peers, ok := before["peers"].([]any)
	if !ok || len(peers) != 1 {
		return "", nil, bad
	}
	peer, ok := peers[0].(map[string]any)
	if !ok {
		return "", nil, bad
	}
	wrappedPeers, ok := after["peers"].([]any)
	if !ok || len(wrappedPeers) != 1 {
		return "", nil, bad
	}
	wrappedPeer, ok := wrappedPeers[0].(map[string]any)
	if !ok {
		return "", nil, bad
	}
	// The ordinary compositor changes only this endpoint's lower and private
	// destination. Compare every other key/PSK/address/parameter byte in place.
	privateDestination := wrappedPeer["address"]
	delete(after, "detour")
	wrappedPeer["address"] = peer["address"]
	sameEndpoint := reflect.DeepEqual(before, after)
	after["detour"], wrappedPeer["address"] = NativeStartLayerTag, privateDestination
	if !sameEndpoint {
		return "", nil, bad
	}
	var layer map[string]any
	outbounds, ok := graph["outbounds"].([]any)
	if !ok {
		return "", nil, bad
	}
	for _, raw := range outbounds {
		row, ok := raw.(map[string]any)
		if !ok {
			return "", nil, bad
		}
		if row["tag"] == NativeStartLayerTag {
			if layer != nil {
				return "", nil, bad
			}
			layer = row
		}
	}
	if layer == nil {
		return "", nil, bad
	}
	result := &nodeAutoPacketBudget{Source: "captured-bare-envelope", OriginalMTU: requested, EndpointMTU: requested}
	oldHost, _ := peer["address"].(string)
	newHost, _ := layer["server"].(string)
	oldIP, oldErr := netip.ParseAddr(oldHost)
	newIP, newErr := netip.ParseAddr(newHost)
	if oldErr != nil || newErr != nil || oldIP != newIP {
		result.Reason = "unchanged-different-captured-path"
		return wrapped, result, nil
	}
	bareEnvelope, err := awgpolicy.EndpointEnvelope(before, nil)
	if err != nil {
		return "", nil, bad
	}
	wrappedEnvelope, err := awgpolicy.EndpointEnvelope(after, layer)
	if err != nil {
		return "", nil, bad
	}
	result.BareMaxBytes = max(requested+bareEnvelope.DataOverhead, bareEnvelope.ControlMax)
	result.WrappedDataBytes = requested + wrappedEnvelope.DataOverhead
	result.WrappedControl = wrappedEnvelope.ControlMax
	// Reuse the exact bidirectional SS/EIH/family/AWG/control and alignment
	// arithmetic. The reference is the old encoded maximum, never a guessed
	// Ethernet MTU. A floor/control/reference failure preserves working Auto
	// bytes and explicitly reports that no new bound could be established.
	if result.BareMaxBytes > 9000 {
		result.Reason = "unchanged-reference-outside-supported-bound"
		return wrapped, result, nil
	}
	bound := result.BareMaxBytes
	if layer["type"] == common.DirectAESOutbound {
		// AWG padding can push even the bare reference above the ordered
		// graph's Auto ceiling. Bound this physical unit before composing.
		bound = min(bound, mobilemtu.AutoPacketCeiling)
	}
	if wrappedEnvelope.ControlMax > bound {
		result.Reason = "unchanged-control-envelope-exceeds-original"
		return wrapped, result, nil
	}
	if bound-wrappedEnvelope.DataOverhead < 1280 {
		result.Reason = "unchanged-ipv6-minimum-prevents-new-bound"
		return wrapped, result, nil
	}
	capacity, err := wrappedEnvelope.Capacity(bound, requested, false)
	if err != nil {
		return "", nil, bad
	}
	target["mtu"] = float64(capacity)
	inbounds, ok := graph["inbounds"].([]any)
	if !ok {
		return "", nil, bad
	}
	var tun map[string]any
	for _, raw := range inbounds {
		row, ok := raw.(map[string]any)
		if !ok {
			return "", nil, bad
		}
		if row["type"] == "tun" {
			if tun != nil {
				return "", nil, bad
			}
			tun = row
		}
	}
	if tun == nil {
		return "", nil, bad
	}
	mtu, err := mtuNumber(tun["mtu"])
	if err != nil {
		return "", nil, bad
	}
	tun["mtu"] = float64(min(mtu, capacity))
	result.Applied, result.Reason, result.EndpointMTU = true, "bounded-to-captured-bare-envelope", capacity
	result.WrappedDataBytes = capacity + wrappedEnvelope.DataOverhead
	body, err := json.Marshal(graph)
	if err != nil {
		return "", nil, bad
	}
	return string(body), result, nil
}
