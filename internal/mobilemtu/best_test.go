package mobilemtu

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"router-vpn/internal/hopmeasure"
	"router-vpn/internal/mtuprobe"
)

func TestBestMTURanking(t *testing.T) {
	row := func(mtu int, rate, idle, loaded float64) Candidate {
		return Candidate{MTU: mtu, Working: true, PacketsSent: 6, PacketsReceived: 6,
			MedianRTT: idle, LoadedRTT: loaded, Download: &hopmeasure.Transfer{Mbps: rate}, Upload: &hopmeasure.Transfer{Mbps: rate}}
	}
	loss := row(1320, 200, 1, 1)
	loss.PacketsReceived--
	bad := row(1340, 200, 1, 1)
	bad.Working = false
	rows := []Candidate{
		row(1280, 100, 3, 50), row(1360, 97, 4, 6), row(1380, 96, 1, 1),
		row(1400, 97, 7, 5), row(1420, 110, 3, 0), row(1500, 180, 1, 1), loss, bad,
		row(1330, math.Inf(1), 1, 1), row(1350, 250, math.NaN(), 1),
	}
	for n := range rows {
		best, ok := Best(rows, 1280, 1280, 1420)
		if !ok || best.MTU != 1360 {
			t.Fatalf("order %d gave %+v", n, best)
		}
		rows = append(rows[1:], rows[0])
	}
	if _, ok := Best(rows[4:], 1280, 1280, 1420); ok {
		t.Fatal("invalid result adopted")
	}
}

func TestBestMTUCeiling(t *testing.T) {
	for ceiling := 1280; ceiling <= 1500; ceiling++ {
		plan := Plan{Original: 1280, Ceiling: ceiling}
		seen := map[int]bool{}
		for _, v := range plan.testSizes() {
			if seen[v] || v < 1280 || v > ceiling {
				t.Fatal(ceiling, v)
			}
			seen[v] = true
		}
		if !seen[1280] || !seen[ceiling] || len(seen) > MaxCandidates {
			t.Fatal(ceiling, seen)
		}
	}
}

type bestTestOwner struct {
	*rawMTUFixture
	proof string
}

func (f *bestTestOwner) ChangeMTU(_ context.Context, expected State, n int) (State, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if expected != f.state || n < 1280 || n > 1500 {
		return f.state, fmt.Errorf("wrong interface or size %d", n)
	}
	f.state.MTU = n
	return f.state, nil
}
func (f *bestTestOwner) DialThroughTunnel(ctx context.Context, expected State, network, addr string) (net.Conn, error) {
	if network != "udp" {
		return f.rawMTUFixture.DialThroughTunnel(ctx, expected, network, addr)
	}
	state, _ := f.Capture()
	if state != expected || addr != "10.77.0.1:45999" {
		return nil, fmt.Errorf("wrong path")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		buf := make([]byte, 1600)
		for {
			n, err := server.Read(buf)
			if err != nil || n != expected.MTU-28 {
				return
			}
			reply, err := mtuprobe.Reply(buf[:n], "fixture-token", f.proof, time.Now())
			if err != nil {
				return
			}
			if _, err = server.Write(reply); err != nil {
				return
			}
		}
	}()
	return client, nil
}

func TestBestMTUAppliesMeasuredWinner(t *testing.T) {
	proof := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/health":
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "node_id": proof, "proof": "router-vpn-private-agent-v1"})
		case "/api/benchmark/download":
			var n int
			fmt.Sscan(r.URL.Query().Get("bytes"), &n)
			if n != 256<<10 && n != 1<<20 {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(n))
			w.Header().Set("X-Routervpn-Benchmark", "download-v1")
			w.Header().Set("X-Routervpn-Benchmark-Bytes", fmt.Sprint(n))
			w.Write(make([]byte, 16384))
			w.(http.Flusher).Flush()
			time.Sleep(15 * time.Millisecond)
			w.Write(make([]byte, n-16384))
		case "/api/benchmark/upload":
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "bytes": n, "direction": "upload", "server_receive_ms": 1, "peer": "10.77.0.2", "proof": "authenticated tunnel-peer private throughput sink"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	owner := &bestTestOwner{&rawMTUFixture{state: State{Session: "one", Path: "path", Interface: "tun", MTU: 1380}, address: server.Listener.Addr().String()}, proof}
	profile := encoded(map[string]any{"id": "home", "node_proof_id": proof, "router_api": "http://10.77.0.1:8787", "api_token": "fixture-token", "socks_host": "10.77.0.1", "mtu_policy": "auto"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := NewWireGuardContext(ctx, owner, strings.Repeat("b", 64), profile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.RunContext(ctx, strings.Repeat("c", 32), true); err != nil {
		t.Fatal(err, c.StatusJSON())
	}
	var status Status
	if err = json.Unmarshal([]byte(c.StatusJSON()), &status); err != nil {
		t.Fatal(err)
	}
	actual, _ := owner.Capture()
	w, ok := Best(status.Candidates, 1380, 1280, 1500)
	if !ok || !status.Measured || !status.Complete || w.MTU != status.EffectiveMTU || actual.MTU != w.MTU || len(status.Candidates) != 5 || w.LoadedRTT <= 0 {
		t.Fatal(status)
	}
}
