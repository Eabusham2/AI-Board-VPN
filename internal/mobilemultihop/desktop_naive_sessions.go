package mobilemultihop

import (
	"encoding/json"

	"router-vpn/internal/multihoprelay"
)

// Both desktop launchers derive concurrency from the captured local preference.
// Transport files, remote bundles and arbitrary JSON cannot enable the option.
func (p *NodeProfile) desktopH3Pair(target string) bool {
	if p == nil || (p.mode != "naive-h3" && p.mode != "custom") {
		return false
	}
	return target == "darwin" && p.profile["mac_naive_h3_parallel"] == true ||
		target == "linux" && p.profile["linux_naive_h3_parallel"] == true
}

// DesktopLaunchGraph serves the standard native launcher. The retained
// desktop owner validates the original physical roots before adapting them
// separately. In both cases the launch digest covers the final session count.
func (p *NodeProfile) DesktopLaunchGraph(target string) (map[string]any, error) {
	if p == nil || p.config == "" {
		return nil, desktopNodePolicyError
	}
	var graph map[string]any
	if json.Unmarshal([]byte(p.config), &graph) != nil || graph == nil {
		return nil, desktopNodePolicyError
	}
	if p.desktopH3Pair(target) {
		capture, err := p.DesktopCapture()
		if err != nil || capture.Mode != p.mode || capture.FinalTag != "proxy" {
			return nil, desktopNodePolicyError
		}
		if err := enableDesktopNaiveH3Pair(graph); err != nil {
			return nil, err
		}
	}
	p.desktopPacketStreams(target, graph)
	return graph, nil
}

// The native desktop client owns both Cronet engines. They use the same
// authenticated transport, captured dialer, DNS resolver and retirement.
// Never accept a concurrency setting from a downloaded transport definition.
func enableDesktopNaiveH3Pair(graph map[string]any) error {
	rows, _ := graph["outbounds"].([]any)
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok || row["type"] != "naive" || row["quic"] != true {
			continue
		}
		validate := multihoprelay.ValidateNaiveTransport
		if _, routed := row["detour"]; routed {
			validate = multihoprelay.ValidateNaiveRoutedTransport
		}
		// DesktopCapture already validated the resolver against the DNS
		// tree. Only the transport projection omits it. The live graph keeps it.
		transport := predecessorCopy(row)
		if resolver, ok := transport["domain_resolver"]; ok {
			if query, err := externalDesktopQuery(resolver); err != nil || !query.Present {
				return desktopNodePolicyError
			}
			delete(transport, "domain_resolver")
		}
		if err := validate(transport, "naive-h3"); err != nil {
			return err
		}
		row["insecure_concurrency"] = float64(2)
	}
	return nil
}
