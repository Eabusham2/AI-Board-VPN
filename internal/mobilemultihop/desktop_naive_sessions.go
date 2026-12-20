package mobilemultihop

import "router-vpn/internal/multihoprelay"

// The native Mac client owns both Cronet engines. They use the same
// authenticated transport, captured dialer, DNS resolver and retirement.
// Never accept a concurrency setting from a downloaded transport definition.
func enableMacNaiveH3Pair(graph map[string]any) error {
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
		if err := validate(row, "naive-h3"); err != nil {
			return err
		}
		row["insecure_concurrency"] = float64(2)
	}
	return nil
}
