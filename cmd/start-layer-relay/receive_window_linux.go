//go:build linux && !android

package main

import (
	"net"
	"router-vpn/internal/directaes"
)

// The kernel returns bursts from local VPN endpoints. Let one reader keep
// draining those replies while the ordered writer authenticates and sends
// the previous burst. Bound extra memory across concurrent sessions.
const (
	replyBlockCount = 24
	replyWidth      = 1536
)

var replyWindows = make(chan struct{}, 8)

type localReplyBlock struct {
	payload  [directaes.MaxReplyBatch][replyWidth]byte
	view     [directaes.MaxReplyBatch][]byte
	n        int
	borrowed bool
}

func (b *localReplyBlock) reset() {
	for i := 0; i < b.n; i++ {
		if !b.borrowed {
			clear(b.view[i])
		}
		b.view[i] = nil
	}
	b.n = 0
	b.borrowed = false
}

type replyWindow struct {
	free     chan *localReplyBlock
	ready    chan *localReplyBlock
	done     chan struct{}
	returned chan struct{}
	err      error // only read after done is closed
}

func newReplyWindow(send func([][]byte) error, interrupt func()) *replyWindow {
	w := &replyWindow{free: make(chan *localReplyBlock, replyBlockCount), ready: make(chan *localReplyBlock, replyBlockCount), done: make(chan struct{}), returned: make(chan struct{}, 1)}
	blocks := make([]localReplyBlock, replyBlockCount)
	for i := range blocks {
		w.free <- &blocks[i]
	}
	go func() {
		defer close(w.done)
		for b := range w.ready {
			err := send(b.view[:b.n])
			borrowed := b.borrowed
			b.reset()
			w.free <- b
			if err != nil {
				w.err = err
				interrupt()
				return
			}
			if borrowed {
				w.returned <- struct{}{}
			}
		}
	}()
	return w
}

// enqueue owns no application buffer after return. For an exceptional
// jumbo reply, loan the whole batch until this writer has finished it.
func (w *replyWindow) enqueue(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	if len(packets) > directaes.MaxReplyBatch {
		return directaes.ErrInvalidPacket
	}
	borrowed := false
	for _, p := range packets {
		if len(p) > directaes.MaxDatagram {
			return directaes.ErrInvalidPacket
		}
		borrowed = borrowed || len(p) > replyWidth
	}
	select {
	case <-w.done:
		return net.ErrClosed
	default:
	}
	var b *localReplyBlock
	select {
	case <-w.done:
		return net.ErrClosed
	case b = <-w.free:
	}
	b.n = len(packets)
	b.borrowed = borrowed
	for i, p := range packets {
		if borrowed {
			b.view[i] = p
			continue
		}
		n := copy(b.payload[i][:], p)
		b.view[i] = b.payload[i][:n:n]
	}
	// A block taken from free always has room in ready.
	w.ready <- b
	if borrowed {
		select {
		case <-w.done:
			return net.ErrClosed
		case <-w.returned:
		}
	}
	return nil
}

func (w *replyWindow) finish() error {
	close(w.ready)
	<-w.done
	for b := range w.ready {
		b.reset()
	}
	return w.err
}
