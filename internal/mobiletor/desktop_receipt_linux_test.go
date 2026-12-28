//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestDesktopConfirmedGrantStorage(t *testing.T) {
	policy := new(fixedBurstAuthority)
	local := netip.MustParseAddrPort("127.0.0.1:18111")
	remote := netip.MustParseAddrPort("127.0.0.1:18112")
	c := fixedBurstSocket(t.Context(), policy, naiveTestSocket(t), local, remote)
	s := c.packet.socket
	defer s.cancel()
	p := s.peers[remote]
	p.request.SocketID = strings.Repeat("1", 32)
	p.request.Capture.SourceSHA256 = strings.Repeat("a", 64)
	p.request.Binding.Owner.IdentitySHA256 = strings.Repeat("b", 64)
	now := time.Now().UnixMilli()
	ack := DesktopSocketReceipt{Grant: p.request, ObservedAt: now, ExpiresAt: now + 9000}
	raw, err := json.Marshal(ack)
	if err != nil {
		t.Fatal(err)
	}
	var offered DesktopSocketReceipt
	if err = json.Unmarshal(raw, &offered); err != nil {
		t.Fatal(err)
	}
	if offered != ack {
		t.Fatal("readback changed in transit")
	}
	current := p.request
	p.applying = true
	if err = s.finishApply(t.Context(), p, DesktopSocketGrant{}, current, offered, nil); err != nil {
		t.Fatal(err)
	}
	r, ok := p.snapshot()
	if !ok || r != offered {
		t.Fatal("lost exact observed grant")
	}
	if unsafe.StringData(r.Grant.Capture.SourceSHA256) != unsafe.StringData(current.Capture.SourceSHA256) || unsafe.StringData(r.Grant.Binding.Owner.IdentitySHA256) != unsafe.StringData(current.Binding.Owner.IdentitySHA256) || unsafe.StringData(r.Grant.SocketID) != unsafe.StringData(current.SocketID) {
		t.Fatal("validated grant retains separate identity strings")
	}
	p.mu.Lock()
	p.request.Sequence++
	p.mu.Unlock()
	if !p.live() {
		t.Fatal("renewal invalidated a still-current readback")
	}
	p.mu.Lock()
	p.request.Binding.Owner.IdentitySHA256 = strings.Repeat("d", 64)
	p.mu.Unlock()
	if p.live() {
		t.Fatal("a replaced owner retained authority")
	}
	p.mu.Lock()
	p.request = current
	p.receipt.ExpiresAt = now - 1
	p.mu.Unlock()
	if p.live() {
		t.Fatal("expired grant reused")
	}
}
