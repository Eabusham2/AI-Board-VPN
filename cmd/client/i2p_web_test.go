package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"router-vpn/internal/common"
)

func TestI2PWebProfile(t *testing.T) {
	plain := common.RouterProfile{ID: "fixture", NodeKind: "router-vpn", BaseTunnel: "shadowsocks"}
	if err := common.NormalizeRouterProfile(&plain); err != nil {
		t.Fatal(err)
	}
	on := true
	enabled, err := applyProfileSettings(plain, profileSettingsRequest{I2PWeb: &on})
	if err != nil || !enabled.I2PWeb || enabled.BaseTunnel != plain.BaseTunnel ||
		publicProfileToken(plain) == publicProfileToken(enabled) {
		t.Fatalf("web choice did not become its own captured policy: %v", err)
	}
	w := httptest.NewRecorder()
	writeProfileSettings(w, enabled)
	var prefs profileSettingsResponse
	if json.Unmarshal(w.Body.Bytes(), &prefs) != nil || !prefs.I2PWeb {
		t.Fatal("settings failed to show the saved web proxy")
	}
	captured, err := snapshotConnectionPreferences(enabled, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(captured)
	if err != nil {
		t.Fatal(err)
	}
	var saved connectionProfilePreferences
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	restored, err := applySavedRouterConnectionPolicy(plain, &saved)
	if err != nil || !restored.I2PWeb {
		t.Fatalf("profile load lost the saved web proxy: %v", err)
	}
	if _, err := applyProfileSettings(enabled, profileSettingsRequest{SocksEnabled: &on}); err == nil {
		t.Fatal("second listener silently accepted")
	}
	off := false
	if updated, err := applyProfileSettings(enabled, profileSettingsRequest{I2PWeb: &off}); err != nil || updated.I2PWeb {
		t.Fatalf("web proxy did not turn off: %v", err)
	}
}
