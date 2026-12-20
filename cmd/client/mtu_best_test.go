package main

import "testing"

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
