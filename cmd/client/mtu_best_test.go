package main

import (
	"slices"
	"testing"

	"router-vpn/internal/mobilemtu"
)

func TestAutomaticMTUUsesPathBudgetInsteadOfStartupFloor(t *testing.T) {
	start := mtuLiveSnapshot{OriginalMTU: 1280}
	for _, test := range []struct {
		transport string
		ceiling   int
	}{
		{`"endpoints":[{"type":"wireguard","tag":"proxy","mtu":1420,"peers":[{"address":"192.0.2.1"}]}],"outbounds":[]`, 1420},
		{`"outbounds":[{"type":"shadowsocks","tag":"proxy"}]`, 1500},
		{`"outbounds":[{"type":"hysteria2","tag":"proxy"}]`, 1500},
	} {
		cfg := `{"inbounds":[{"type":"tun","tag":"tun-in","mtu":1280,"auto_route":true,"strict_route":true}],` + test.transport + `,"route":{"final":"proxy"}}`
		limit := bestMTUGraphCeiling(cfg, start.OriginalMTU)
		sizes := automaticMTUSizes(start, limit, 9000)
		if limit != test.ceiling || len(sizes) < 2 || len(sizes) > mobilemtu.MaxCandidates || sizes[0] != 1280 ||
			slices.Max(sizes) != limit || slices.Min(sizes) != 1280 {
			t.Fatalf("controller lost its path budget: %d, %v", limit, sizes)
		}
		var result mtuMeasurementResult
		for _, n := range sizes {
			result.Results = append(result.Results, mtuWinner{MTU: n})
		}
		if !result.matchesSizes(sizes) {
			t.Fatal("complete measurements rejected")
		}
		result.Results[1].MTU = sizes[0]
		if result.matchesSizes(sizes) {
			t.Fatal("substituted measurements accepted")
		}
		result.Results = result.Results[:1]
		if result.matchesSizes(sizes) {
			t.Fatal("truncated measurements accepted")
		}
	}
	if sizes := automaticMTUSizes(start, 1280, 1440); !slices.Equal(sizes, []int{1280}) {
		t.Fatal("escaped the confirmed ceiling", sizes)
	}
}

func TestBestMTUBurstEvidence(t *testing.T) {
	row := func(size int, rate, idle, loaded float64) mtuWinner {
		return mtuWinner{MTU: size, Working: true, SuccessRatio: 1, Mbps: rate, MedianRTTMs: idle, LoadedRTTMs: loaded}
	}
	lost := row(1320, 500, 1, 2)
	lost.SuccessRatio = 0.99
	m := mtuMeasurementResult{OriginalMTU: 1280, Results: []mtuWinner{row(1280, 100, 4, 33), lost, row(1400, 98, 5, 9), row(1420, 150, 4, 0)}}
	rows, err := m.selectBest(1420)
	if err != nil || len(rows) != 4 || m.Winner.MTU != 1400 || rows[1].Working {
		t.Fatal(rows, err, m.Winner)
	}
	if _, err = m.selectBest(1419); err == nil {
		t.Fatal("accepted result above path ceiling")
	}
	m.Results = append(m.Results, m.Results[0])
	if _, err = m.selectBest(1420); err == nil {
		t.Fatal("accepted duplicate test size")
	}
}

func TestBestMTUUsesCapturedPacketOverhead(t *testing.T) {
	const graph = `{"inbounds":[{"type":"tun","tag":"tun-in","mtu":1380,"auto_route":true,"strict_route":true}],
 "outbounds":[], "endpoints":[
 {"type":"wireguard","tag":"proxy","mtu":1420,"detour":"entry-wg","private_key":"test-final","peers":[{"address":"192.0.2.2"}]},
 {"type":"routervpn-amneziawg","tag":"entry-wg","mtu":1500,"private_key":"test-entry","amnezia":{"s4":"32"}}],
 "route":{"final":"proxy"}}`
	if got := bestMTUGraphCeiling(graph, 1280); got != 1420 {
		t.Fatalf("nested packet budget = %d", got)
	}
	if got := bestMTUGraphCeiling("{}", 1300); got != 1300 {
		t.Fatalf("unrecognized graph raised limit = %d", got)
	}
}
