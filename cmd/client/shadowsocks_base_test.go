package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"router-vpn/internal/common"
)

func TestShadowsocksBase(t *testing.T) {
	modes, err := loadLogicalModes("../../configs/client/logical-modes.json")
	if err != nil {
		t.Fatal(err)
	}
	ss := "shadowsocks"
	profile, err := applyProfileSettings(common.RouterProfile{ID: "paired", NodeKind: "router-vpn", BaseFallback: true}, profileSettingsRequest{BaseTunnel: &ss})
	if err != nil || profile.BaseTunnel != ss {
		t.Fatalf("saving the base failed: %v", err)
	}
	var saved connectionProfilePreferences
	if err := json.Unmarshal([]byte(`{"base_tunnel":"shadowsocks","jumbo_tun":true,"base_fallback":true}`), &saved); err != nil || saved.BaseTunnel != ss || !saved.JumboTUN {
		t.Fatalf("restoring the saved Shadowsocks base failed: %v", err)
	}
	if got := resolveMultihopEntryBase(profile, common.RouterProfile{BaseTunnel: "awg"}, "auto"); got != "awg" {
		t.Fatalf("changed the independent multihop entry: %v", got)
	}
	catalog := make(map[string]logicalMode)
	for _, m := range modes {
		catalog[m.ID] = m
	}
	raw := catalog["base-raw"]
	for _, requested := range []string{"auto", ss} {
		got := candidatesForLogical(raw, profile, requested)
		if !slices.Equal(got, []runtimeCandidate{{RuntimeID: ss, Base: ss}}) {
			t.Fatalf("unexpected raw candidates for %q: %v", requested, got)
		}
	}
	if got := candidatesForLogical(catalog[ss], profile, "awg"); !slices.Equal(got, []runtimeCandidate{{RuntimeID: ss, Base: "native"}}) {
		t.Fatalf("standalone mode changed: %v", got)
	}
	for _, id := range []string{"base-pq", "max-quic", "max-tls", "all"} {
		if got := candidatesForLogical(catalog[id], profile, "auto"); len(got) != 0 {
			t.Fatalf("accepted a proxy in %s: %v", id, got)
		}
	}
	if got := desktopNodeALLCandidates(logicalBaseOrder(profile, "auto", true)); len(got) != 0 {
		t.Fatalf("invented an ALL transport: %v", got)
	}
	if got := candidatesForLogical(raw, common.RouterProfile{}, "auto"); !slices.Equal(got, []runtimeCandidate{{RuntimeID: "wg", Base: "wg"}, {RuntimeID: "awg2-fast", Base: "awg"}}) {
		t.Fatalf("changed automatic fallback: %v", got)
	}
}

func TestShadowsocksBaseEarlierBundle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logical-modes.json")
	data := `[{"id":"base-raw","name":"Raw","base_selector":true,"variants":{"wg":"wg","awg":"awg2-fast"}},
	          {"id":"shadowsocks","name":"SS","variants":{"native":"shadowsocks"}}]`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	modes, err := loadLogicalModes(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := candidatesForLogical(modes[0], common.RouterProfile{}, "shadowsocks"); len(got) != 1 || got[0].RuntimeID != "shadowsocks" {
		t.Fatalf("existing paired profile was not reused: %v", got)
	}
}

func TestShadowsocksBaseCapabilities(t *testing.T) {
	// Use only an in-memory mode list without any external check commands.
	t.Setenv("HOMEVPN_ROOT", t.TempDir())
	profile := common.RouterProfile{ID: "paired", Endpoint: "example.invalid", BaseTunnel: "shadowsocks"}
	a := &app{
		cfg:      common.ClientConfig{ModesFile: "../../configs/client/modes.json"},
		profiles: common.RouterProfileStore{SelectedID: profile.ID, Profiles: []common.RouterProfile{profile}},
		modes:    []common.Mode{{ID: "wg"}, {ID: "awg2-fast"}, {ID: "shadowsocks", JumboSupported: true, DAITASupported: true}},
	}
	status := func() logicalModeStatus {
		for _, row := range a.logicalStatuses() {
			if row.ID == "base-raw" {
				return row
			}
		}
		t.Fatal("Raw tunnel missing")
		return logicalModeStatus{}
	}
	if got := status(); !got.Available || !got.JumboSupported || !got.DAITASupported || got.Fallback || !slices.Equal(got.ReadyBases, []string{"shadowsocks"}) {
		t.Fatalf("Shadowsocks capabilities: %+v", got)
	}
	a.profiles.Profiles[0].BaseTunnel = "wg"
	if got := status(); got.JumboSupported || !slices.Equal(got.ReadyBases, []string{"awg", "wg"}) {
		t.Fatalf("packet capabilities: %+v", got)
	}
	a.profiles.Profiles[0].BaseTunnel = "shadowsocks"
	a.modes = a.modes[:2]
	if got := status(); got.Available || got.Reason == "" {
		t.Fatal("missing Shadowsocks runtime must stay unavailable")
	}
}
