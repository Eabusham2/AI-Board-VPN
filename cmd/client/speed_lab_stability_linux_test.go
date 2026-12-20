//go:build linux && !android

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"
)

func TestLinuxSpeedLabStabilityOptIn(t *testing.T) {
	for _, test := range []struct {
		body    string
		enabled bool
	}{{"{}", false}, {`{"stability_test":true}`, true}, {`{"stability_test":false}`, false}} {
		var q speedLabRequest
		if err := json.Unmarshal([]byte(test.body), &q); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/speed-lab/run", nil)
		ctx := q.withSpeedLabDiagnostics(req).Context()
		if !test.enabled && ctx != req.Context() {
			t.Fatal("a default speed request acquired a diagnostics context")
		}
		tr := new(http.Transport)
		got, m := speedLabBulkContext(ctx, &http.Client{Transport: tr})
		if (m != nil) != test.enabled || (httptrace.ContextClientTrace(got) != nil) != test.enabled {
			t.Fatal("unexpected sampling", test)
		}
		if !speedLabWideDownloads || tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() {
			t.Fatal("transfer policy changed")
		}
		if !test.enabled && (m.sample() || m.result() != nil || got != ctx) {
			t.Fatal("ordinary speed run observed counters")
		}
		if test.enabled && !m.result().Partial {
			t.Fatal("unobserved sockets marked complete")
		}
	}
}
