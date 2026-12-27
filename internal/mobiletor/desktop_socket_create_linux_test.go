//go:build linux

package mobiletor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func linuxCreateTicket(t *testing.T, i int) *desktopLinuxCreateWaiter {
	t.Helper()
	capture := DesktopSocketCapture{SessionID: strings.Repeat("a", 32), SourceSHA256: strings.Repeat("b", 64), NetworkID: strings.Repeat("c", 32)}
	owner := DesktopSocketKernelOwner{Kind: "unix-isolated-uid", IdentitySHA256: strings.Repeat("4", 64), ProcessID: uint32(os.Getpid()), Generation: 1}
	binding := DesktopSocketBinding{Owner: owner, LocalAddress: netip.MustParseAddr("127.0.0.1"), InterfaceName: "lo", InterfaceIndex: 1}
	return &desktopLinuxCreateWaiter{ctx: t.Context(), request: DesktopSocketCreation{Capture: capture, Binding: binding, Network: "tcp", SocketID: fmt.Sprintf("%032x", i+1)}}
}

func TestLinuxCreatorPendingOwners(t *testing.T) {
	var queue desktopLinuxCreateQueue
	var pending [8]*desktopLinuxCreateWaiter
	for i := range pending {
		pending[i] = linuxCreateTicket(t, i)
		queue.waiting = append(queue.waiting, pending[i])
	}
	pending[0].request.Binding.InterfaceIndex++
	pending[1].request.Capture.NetworkID = strings.Repeat("9", 32)
	var cancel context.CancelFunc
	pending[2].ctx, cancel = context.WithCancel(t.Context())
	cancel()
	pending[3].ctx, cancel = context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	group := queue.take(pending[4])
	if len(group) != 4 || len(queue.waiting) != 4 {
		t.Fatal("changed a different owner, deadline or cancelled operation")
	}
	for i, w := range group {
		if w != pending[i+4] || queue.waiting[i] != pending[i] {
			t.Fatal("creation order changed")
		}
	}
	if len(queue.take(pending[2])) != 1 || len(queue.waiting) != 3 {
		t.Fatal("cancelled ticket absorbed another request")
	}
	queue.waiting = nil
	for i := range 7 {
		queue.waiting = append(queue.waiting, linuxCreateTicket(t, i))
	}
	if len(queue.take(queue.waiting[0])) != desktopLinuxMaxCreators || len(queue.waiting) != 3 {
		t.Fatal("unbounded concurrent creators")
	}
}

func TestLinuxCreatorRequestScope(t *testing.T) {
	a, b := linuxCreateTicket(t, 0).request, linuxCreateTicket(t, 1).request
	original := desktopLinuxRequest{Operation: "create", Capture: a.Capture, Sequence: 2, Creation: a}
	plain, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var msg desktopLinuxControlRequest
	if err = json.Unmarshal(plain, &msg); err != nil || msg.Creation != a || msg.ReadyTCP != nil {
		t.Fatal("single creation changed")
	}
	msg.ReadyTCP = []DesktopSocketCreation{b}
	joined, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	var copy desktopLinuxControlRequest
	if err = json.Unmarshal(joined, &copy); err != nil || copy.Creation != a || len(copy.ReadyTCP) != 1 || copy.ReadyTCP[0] != b {
		t.Fatal("changed creator envelope")
	}
	decoder := json.NewDecoder(strings.NewReader(string(joined)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&original) == nil {
		t.Fatal("unprivileged single-use channel accepted multiple requests")
	}
}

func TestLinuxCreatorRefuseBeforeLaunch(t *testing.T) {
	a, b := linuxCreateTicket(t, 0).request, linuxCreateTicket(t, 1).request
	for _, test := range []struct {
		name   string
		change func(*desktopLinuxGuardian, *DesktopSocketCreation)
	}{
		{"unbound", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { g.nft = nil }},
		{"foreign node", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { g.nft.TableName = "other" }},
		{"off", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { g.options.HostProtectionOff = true }},
		{"duplicate", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { b.SocketID = a.SocketID }},
		{"existing", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) {
			g.sockets[b.SocketID] = &desktopLinuxOwnedSocket{}
		}},
		{"association", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) {
			g.socks[b.SocketID] = desktopLinuxSOCKSAssociation{}
		}},
		{"UDP", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { b.Network = "udp" }},
		{"source", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { b.Binding.InterfaceIndex++ }},
		{"capture", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) { b.Capture.SessionID = "" }},
		{"capacity", func(g *desktopLinuxGuardian, b *DesktopSocketCreation) {
			for i := 0; i < DesktopSocketLimit-1; i++ {
				g.sockets[fmt.Sprint(i)] = &desktopLinuxOwnedSocket{}
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := &desktopLinuxGuardian{owner: a.Binding.Owner, capture: a.Capture, nft: desktopLinuxNFTForCapture(a.Capture, true), sockets: map[string]*desktopLinuxOwnedSocket{}, socks: map[string]desktopLinuxSOCKSAssociation{}}
			other := b
			test.change(g, &other)
			before := len(g.sockets)
			if group, err := g.createReady(t.Context(), a, []DesktopSocketCreation{other}); err == nil || len(group) != 0 || len(g.sockets) != before || !strings.Contains(err.Error(), "TCP creation") {
				t.Fatalf("invalid group reached a worker: %v", err)
			}
		})
	}
}

func TestLinuxCreatorPrivateReplies(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned test channel requires Linux root")
	}
	for _, issue := range []string{"none", "sequence", "owner", "missing", "order"} {
		t.Run(issue, func(t *testing.T) {
			a, b := linuxCreateTicket(t, 0), linuxCreateTicket(t, 1)
			ch, file, e := desktopLinuxSocketPair()
			if e != nil {
				t.Fatal(e)
			}
			defer ch.Close()
			second, e := net.FileConn(file)
			file.Close()
			if e != nil {
				t.Fatal(e)
			}
			defer second.Close()
			peer := second.(*net.UnixConn)
			self, e := os.FindProcess(os.Getpid())
			if e != nil {
				t.Fatal(e)
			}
			defer self.Release()
			p := &DesktopLinuxSocketPolicy{capture: a.request.Capture, owner: a.request.Binding.Owner, channel: ch, command: &exec.Cmd{Process: self}}
			p.current.Store(true)
			p.observed.Store(time.Now().UnixMilli())
			defer func() {
				for _, w := range []*desktopLinuxCreateWaiter{a, b} {
					if w.result.File != nil {
						w.result.File.Close()
					}
				}
			}()
			left, right, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer left.Close()
			defer right.Close()
			done := make(chan error, 1)
			go func() {
				var req desktopLinuxControlRequest
				f, err := desktopLinuxReceive(peer, &req, uint32(os.Getpid()), 0)
				if f != nil {
					f.Close()
				}
				if err != nil || f != nil || req.Creation != a.request || len(req.ReadyTCP) != 1 || req.ReadyTCP[0] != b.request {
					done <- fmt.Errorf("wrong request %v", err)
					return
				}
				first := desktopLinuxReply{Sequence: req.Sequence, Capture: req.Capture, Creation: req.Creation}
				next := desktopLinuxReply{Sequence: req.Sequence, Capture: req.Capture, Creation: b.request}
				if err = desktopLinuxSend(peer, first, left); err != nil {
					done <- err
					return
				}
				var fd *os.File = right
				switch issue {
				case "sequence":
					next.Sequence++
				case "owner":
					next.Capture.NetworkID = ""
				case "missing":
					fd = nil
				case "order":
					next.Creation = first.Creation
				}
				done <- desktopLinuxSend(peer, next, fd)
			}()
			err := p.createReady([]*desktopLinuxCreateWaiter{a, b})
			if e = <-done; e != nil {
				t.Fatal(e)
			}
			if (err == nil) != (issue == "none") || p.current.Load() != (issue == "none") || !p.socketActivity {
				t.Fatalf("unexpected reply state %v", err)
			}
			if issue == "none" && (a.result.File == nil || b.result.File == nil || a.result.Creation != a.request || b.result.Creation != b.request) {
				t.Fatal("missing file owner")
			}
		})
	}
}
