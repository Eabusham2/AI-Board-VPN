//go:build linux

package mobiletor

import (
	"context"
	"errors"
	"net"
	"sync"
)

// Only the privileged, node-scoped control channel accepts a list. The
// unprivileged creator still receives exactly one ordinary creation.
type desktopLinuxControlRequest struct {
	desktopLinuxRequest
	ReadyTCP []DesktopSocketCreation `json:",omitempty"`
}

// A creator has its own isolated process, credentials and private channel.
// Overlap only the launches that are already waiting behind another control
// operation. There is no timer, speculative socket or shared creator.
const desktopLinuxMaxCreators = 4

type desktopLinuxCreateWaiter struct {
	ctx     context.Context
	request DesktopSocketCreation
	result  DesktopSocketCreated
	err     error
	ready   bool
}

type desktopLinuxCreateQueue struct {
	sync.Mutex
	waiting []*desktopLinuxCreateWaiter
}

// Called under the policy's control mutex. Each caller acquires that mutex
// before using its result, including callers whose files arrived together.
// Never tie an earlier caller deadline to a later one.
func (q *desktopLinuxCreateQueue) take(first *desktopLinuxCreateWaiter) []*desktopLinuxCreateWaiter {
	q.Lock()
	defer q.Unlock()
	group := []*desktopLinuxCreateWaiter{first}
	left := q.waiting[:0]
	deadline, bounded := first.ctx.Deadline()
	for _, w := range q.waiting {
		if w == first {
			continue
		}
		if len(group) < desktopLinuxMaxCreators && first.ctx.Err() == nil && w.ctx.Err() == nil &&
			w.request.Binding == first.request.Binding && w.request.Capture == first.request.Capture {
			until, hasDeadline := w.ctx.Deadline()
			if !hasDeadline || bounded && !until.Before(deadline) {
				group = append(group, w)
				continue
			}
		}
		left = append(left, w)
	}
	clear(q.waiting[len(left):])
	q.waiting = left
	return group
}

func (p *DesktopLinuxSocketPolicy) createTCP(ctx context.Context, c DesktopSocketCreation) (DesktopSocketCreated, error) {
	w := &desktopLinuxCreateWaiter{ctx: ctx, request: c}
	p.creators.Lock()
	p.creators.waiting = append(p.creators.waiting, w)
	p.creators.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !w.ready {
		group := p.creators.take(w)
		err := p.createReady(group)
		for _, item := range group {
			item.ready = true
			item.err = err
		}
	}
	// As on the single path the caller must own and retire even a late file.
	return w.result, errors.Join(w.err, ctx.Err())
}

// There is one authenticated control sequence and exactly one descriptor
// message per original creation. Do not publish a partial sequence or allow
// a failed reply to be mistaken for the next operation.
func (p *DesktopLinuxSocketPolicy) createReady(group []*desktopLinuxCreateWaiter) error {
	first := group[0]
	req := desktopLinuxRequest{Operation: "create", Capture: p.capture, Creation: first.request}
	var extra [desktopLinuxMaxCreators - 1]DesktopSocketCreation
	for i, w := range group[1:] {
		extra[i] = w.request
	}
	reply, file, err := p.callLocked(first.ctx, req, nil, true, extra[:len(group)-1]...)
	for i, w := range group {
		if i != 0 {
			reply = desktopLinuxReply{}
			file, err = desktopLinuxReceive(p.channel, &reply, uint32(p.command.Process.Pid), 0)
		}
		w.result = DesktopSocketCreated{Creation: reply.Creation, File: file}
		if i == 0 && err != nil {
			return err
		}
		if err != nil || file == nil || reply.Sequence != p.sequence || reply.Capture != p.capture || reply.Creation != w.request || reply.Error != "" {
			p.current.Store(false)
			p.channel.Close()
			return errors.Join(err, errors.New("Linux TCP creation lost its ordered receipt"))
		}
	}
	return nil
}

// The guardian serializes admission and publication. Each child uses the
// original create path with a private ownership map, and cannot bind a device,
// grant a tuple or use any socket already held by the session.
func (g *desktopLinuxGuardian) createReady(ctx context.Context, first DesktopSocketCreation, extra []DesktopSocketCreation) ([]*desktopLinuxOwnedSocket, error) {
	if g.nft == nil || g.options.HostProtectionOff || g.nft.HostProtectionOff || g.nft.TableName != desktopLinuxNodeTable(g.capture) ||
		len(extra) < 1 || len(extra) >= desktopLinuxMaxCreators || len(g.sockets)+1+len(extra) > DesktopSocketLimit {
		return nil, errors.New("Linux TCP creation outside the protected node limit")
	}
	group := append([]DesktopSocketCreation{first}, extra...)
	for i, c := range group {
		_, associated := g.socks[c.SocketID]
		if c.Capture != g.capture || c.Binding != first.Binding || c.Binding.Owner != g.owner || c.Network != "tcp" ||
			!desktopSocketHex(c.SocketID, 32) || g.sockets[c.SocketID] != nil || associated {
			return nil, errors.New("Linux concurrent TCP creation changed owner")
		}
		for _, prev := range group[:i] {
			if prev.SocketID == c.SocketID {
				return nil, errors.New("Linux concurrent TCP creation repeated a socket")
			}
		}
	}
	owned := make([]*desktopLinuxOwnedSocket, len(group))
	failures := make([]error, len(group))
	var children sync.WaitGroup
	for i, c := range group {
		children.Add(1)
		go func() {
			defer children.Done()
			child := desktopLinuxGuardian{capture: g.capture, options: g.options, owner: g.owner, uid: g.uid, sockets: make(map[string]*desktopLinuxOwnedSocket)}
			_, failures[i] = child.create(ctx, c)
			owned[i] = child.sockets[c.SocketID]
		}()
	}
	children.Wait()
	if err := errors.Join(ctx.Err(), errors.Join(failures...)); err != nil {
		for _, s := range owned {
			if s != nil {
				err = errors.Join(err, s.file.Close())
			}
		}
		return nil, err
	}
	for _, s := range owned {
		g.sockets[s.creation.SocketID] = s
	}
	return owned, nil
}

func desktopLinuxSendCreated(channel *net.UnixConn, reply desktopLinuxReply, sockets []*desktopLinuxOwnedSocket) error {
	for _, s := range sockets {
		reply.Creation = s.creation
		if err := desktopLinuxSend(channel, reply, s.file); err != nil {
			return err
		}
	}
	return nil
}
