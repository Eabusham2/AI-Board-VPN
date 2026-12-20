package mobilemultihop

import "testing"

func TestCustomPairedPacketEdge(t *testing.T) {
	const host = "192.0.2.8"
	const service = "192.168.10.1"
	edge := func() map[string]any {
		return map[string]any{"type": PQType, "detour": "next", "peers": []any{map[string]any{"address": host, "port": float64(51820)}}, "pq": map[string]any{"endpoint": host + ":34561"}}
	}
	for _, change := range []func(map[string]any){
		func(row map[string]any) { delete(row, "detour") },
		func(row map[string]any) { row["pq"].(map[string]any)["endpoint"] = "192.0.2.9:34561" },
		func(row map[string]any) { row["peers"].([]any)[0].(map[string]any)["address"] = "192.0.2.9" },
		func(row map[string]any) { delete(row, "peers") },
	} {
		row := edge()
		change(row)
		if customBindPrivateDestination(row, host, service) == nil {
			t.Fatal("accepted unrelated or undetoured packet origin")
		}
	}
	row := edge()
	if err := customBindPrivateDestination(row, host, service); err != nil {
		t.Fatal(err)
	}
	peer := row["peers"].([]any)[0].(map[string]any)
	if peer["address"] != service || peer["port"] != float64(51820) || row["pq"].(map[string]any)["endpoint"] != service+":34561" || row["detour"] != "next" {
		t.Fatal("lost service or handshake binding")
	}
}
