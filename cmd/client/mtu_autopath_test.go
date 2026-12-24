package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"router-vpn/internal/common"
)

func TestDesktopAutomaticMTUHintStaysWithItsPath(t *testing.T) {
	// The same router can keep its profile while switching between AWG
	// Strong and WG + PQ. The old size must not enter a new path's probes.
	const prior = "15a5aff15a5aff15a5aff15a"
	const changed = "aabbcc0123456789aabbccdd"
	now := time.Now().UTC()
	p := common.RouterProfile{EffectiveMTU: 1360, EffectiveMTUPathKey: prior, EffectiveMTUSource: "auto-throughput", EffectiveMTUTestedAt: now.Format(time.RFC3339Nano)}
	live := mtuLiveSnapshot{OriginalMTU: 1280}
	base := automaticMTUSizes(live, 1420, 0)
	hinted := automaticMTUSizes(live, 1420, p.EffectiveMTU)
	if slices.Contains(base, 1360) || !slices.Contains(hinted, 1360) {
		t.Fatal("the fixture needs distinct probes")
	}
	plan := planAutomaticMTU(live, 1420, p, now)
	env := plan.environment()
	if !slices.Contains(env, "HOMEVPN_MTU_AUTO_SIZES=1280,1420,1340") || !slices.Contains(env, "HOMEVPN_MTU_AUTO_HINT_KEY="+prior) || !slices.Contains(env, "HOMEVPN_MTU_AUTO_HINT_SIZES=1280,1360,1420,1340") {
		t.Fatal(env)
	}
	for _, tc := range []struct {
		key    string
		probes []int
		ok     bool
	}{{prior, hinted, true}, {changed, base, true}, {prior, base, false}, {changed, hinted, false}, {prior, []int{1280, 1360}, false}, {changed, []int{1420, 1280, 1340}, false}} {
		result := mtuMeasurementResult{PathKey: tc.key}
		for _, n := range tc.probes {
			result.Results = append(result.Results, mtuWinner{MTU: n})
		}
		if plan.accepts(result) != tc.ok {
			t.Fatalf("wrong list accepted for %s %v", tc.key, tc.probes)
		}
	}
	for _, modify := range []func(*common.RouterProfile){
		func(p *common.RouterProfile) { p.EffectiveMTU = 1500 },
		func(p *common.RouterProfile) { p.EffectiveMTU = 1280 },
		func(p *common.RouterProfile) { p.EffectiveMTU = 1340 },
		func(p *common.RouterProfile) { p.EffectiveMTUPathKey = strings.ToUpper(prior) },
		func(p *common.RouterProfile) { p.EffectiveMTUPathKey = "" },
		func(p *common.RouterProfile) { p.EffectiveMTUPathKey = strings.Repeat("z", 24) },
		func(p *common.RouterProfile) { p.EffectiveMTUSource = "manual" },
		func(p *common.RouterProfile) {
			p.EffectiveMTUTestedAt = now.Add(-25 * time.Hour).Format(time.RFC3339Nano)
		},
		func(p *common.RouterProfile) {
			p.EffectiveMTUTestedAt = now.Add(6 * time.Minute).Format(time.RFC3339Nano)
		},
	} {
		wrong := p
		modify(&wrong)
		next := planAutomaticMTU(live, 1420, wrong, now)
		if !slices.Equal(next.base, base) || len(next.environment()) != 1 {
			t.Fatal("foreign hint", next)
		}
	}
	if a := planAutomaticMTU(live, 1200, p, now); len(a.base) != 0 || len(a.environment()) != 0 {
		t.Fatal("invalid ceiling enabled Auto")
	}
	p.EffectiveMTUSource = "auto-throughput-multihop-exit-path"
	if len(planAutomaticMTU(live, 1420, p, now).environment()) != 3 {
		t.Fatal("valid graph hint missing")
	}
}
