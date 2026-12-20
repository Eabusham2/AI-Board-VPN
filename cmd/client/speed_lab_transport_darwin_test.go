//go:build darwin && !ios

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"router-vpn/internal/mobilemultihop"
)

func TestMacSpeedLabSelection(t *testing.T) {
	q := macTransportTest{HomeLAN: true, Base: "awg", Test: mobilemultihop.TransportMeasurement{
		Mode: "all", Host: "192.168.1.2", EnrolledHost: "192.0.2.19", Phase: "check", Seconds: 3, Streams: 2}}
	if modes, err := q.modes(); err != nil || !slices.Equal(modes, []string{"max-tls-awg", "max-quic-awg"}) {
		t.Fatal("ALL lost its selected base or preference")
	}
	q.Base = ""
	q.Test.Mode = "custom"
	q.Transports = []string{"wg-pq", "shadowsocks", "hysteria2"}
	if modes, err := q.modes(); err != nil || !slices.Equal(modes, []string{"custom"}) {
		t.Fatal("CUSTOM was replaced")
	}
	for _, change := range []func(*macTransportTest){
		func(m *macTransportTest) { m.HomeLAN = false },
		func(m *macTransportTest) { m.Test.Node = "injected" },
		func(m *macTransportTest) { m.Test.Host = "192.0.2.21" },
		func(m *macTransportTest) { m.Test.Mode = "max-tls-wg" },
		func(m *macTransportTest) { m.ParallelH3 = true },
		func(m *macTransportTest) { m.Test.Streams = 3 },
		func(m *macTransportTest) { m.Transports = nil },
	} {
		other := q
		change(&other)
		if _, err := other.modes(); err == nil {
			t.Fatal("unexpected admission")
		}
	}
}

func TestMacRouteObservationDoesNotLoadCatalog(t *testing.T) {
	a := new(app)
	read := func() map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		a.nativeMultihopStatus(w, httptest.NewRequest(http.MethodGet, "/api/multihop/status?view=route", nil))
		var result map[string]any
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &result) != nil ||
			result["standard_exit_capabilities"] != nil || result["standard_exits"] != nil || result["nodes"] == nil {
			t.Fatal("unexpected route poll response")
		}
		return result
	}
	if read()["connected"] != false {
		t.Fatal("invented a route")
	}
	a.state.Mode = "multihop"
	a.state.Connected = true
	graph := activeMultihopGraph{EntryID: "one", ExitID: "two", Started: time.Now()}
	activeMultihopGraphs.Store(a, graph)
	defer activeMultihopGraphs.Delete(a)
	first := read()
	if first["connected"] != true || first["active_route_id"] != graph.mapRouteID() || first["actual_exit_id"] != "two" || first["actual_entry_id"] != "one" {
		t.Fatal("lost active route")
	}
	graph.Started = graph.Started.Add(time.Second)
	activeMultihopGraphs.Store(a, graph)
	if next := read(); next["active_route_id"] == first["active_route_id"] {
		t.Fatal("stale route on reconnection")
	}
}
