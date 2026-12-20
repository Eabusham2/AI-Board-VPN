//go:build linux && !android

package main

import (
	"net"
	"sync"

	"router-vpn/internal/directaes"
)

// The kernel returns bursts from local VPN endpoints. Let one reader keep
// draining those replies while the ordered writer authenticates and sends
// the previous burst. Bound extra memory across concurrent sessions.
const (
	replyBlockCount = 24
	replyWidth      = 1536

	// Let a paused writer absorb one more 64-datagram GRO burst.
	// At most 96 KiB of copied payload per window, allocated on demand.
	replySpillBlocks = 64 / directaes.MaxReplyBatch
)

var replyWindows = make(chan struct{}, 8)

type localReplyBlock struct {
	payload  [directaes.MaxReplyBatch][replyWidth]byte
	view     [directaes.MaxReplyBatch][]byte
	n        int
	borrowed bool
}

func (b *localReplyBlock) appendReplies(packets [][]byte) int {
	count := min(len(packets), len(b.view)-b.n)
	for _, p := range packets[:count] {
		i := b.n
		n := copy(b.payload[i][:], p)
		b.view[i] = b.payload[i][:n:n]
		b.n++
	}
	return count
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
	onSpill  func()             // single reader, cleared after first pressure event
	spare    int                // unallocated spill blocks, owned by the single GRO reader
	failed   []*localReplyBlock // only read after done is closed
	err      error              // only read after done is closed

	// Only the last queued, copied block can grow. Detach it before
	// sealing so neither a send nor a retry ever holds this lock.
	mu   sync.Mutex
	tail *localReplyBlock
}

func newReplyWindow(send func([][]byte) error, interrupt func()) *replyWindow {
	return startReplyWindow(send, interrupt, false)
}

func startReplyWindow(send func([][]byte) error, interrupt func(), tunnel bool) *replyWindow {
	const limit = replyBlockCount + replySpillBlocks
	w := &replyWindow{
		free: make(chan *localReplyBlock, limit), ready: make(chan *localReplyBlock, limit),
		done: make(chan struct{}), returned: make(chan struct{}, 1),
	}
	blocks := make([]localReplyBlock, replyBlockCount)
	for i := range blocks {
		w.free <- &blocks[i]
	}
	go func() {
		defer close(w.done)
		const blocksPerWrite = directaes.MaxReadyReplies / directaes.MaxReplyBatch
		var group [blocksPerWrite]*localReplyBlock
		var ready [directaes.MaxReadyReplies][]byte
		for first := range w.ready {
			// One consumer owns this channel. Drain only what is already
			// queued at this point. A lone reply never waits for more input.
			group[0] = first
			count := 1
			if tunnel && !first.borrowed {
				count += min(len(w.ready), len(group)-1)
				for i := 1; i < count; i++ {
					group[i] = <-w.ready
				}
			}
			// Detach any partial tail under the same lock as the producer.
			// A jumbo loan stops the producer until we return it, so it can
			// only be the last block. Keep its full-size sealing slots.
			w.mu.Lock()
			for _, b := range group[:count] {
				if w.tail == b {
					w.tail = nil
				}
			}
			w.mu.Unlock()
			last := group[count-1]
			loan := last.borrowed
			n := 0
			for _, b := range group[:count] {
				if !b.borrowed {
					n += copy(ready[n:], b.view[:b.n])
				}
			}
			var err error
			if n != 0 {
				err = send(ready[:n:n])
				clear(ready[:n])
			}
			if err == nil && loan {
				err = send(last.view[:last.n:last.n])
			}
			for _, b := range group[:count] {
				b.reset()
			}
			if err != nil {
				// Do not wake the producer with free slots after a writer error.
				w.err, w.failed = err, group[:count]
				interrupt()
				return
			}
			for _, b := range group[:count] {
				w.free <- b
			}
			clear(group[:count])
			if loan {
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
	// Short reads (including unsegmented UDP on a GRO socket) would
	// otherwise strand most of the bounded window. Publish immediately
	// and fill unused slots only while the writer is still behind.
	if !borrowed {
		w.mu.Lock()
		if b := w.tail; b != nil {
			packets = packets[b.appendReplies(packets):]
			if b.n == len(b.view) {
				w.tail = nil
			}
		}
		w.mu.Unlock()
		if len(packets) == 0 {
			return nil
		}
	}
	var b *localReplyBlock
	if !borrowed && w.spare > 0 {
		select {
		case b = <-w.free:
		default:
			if w.onSpill != nil {
				w.onSpill()
				w.onSpill = nil
			}
			w.spare--
			b = new(localReplyBlock)
		}
	} else {
		select {
		case <-w.done:
			return net.ErrClosed
		case b = <-w.free:
		}
	}
	if borrowed {
		b.borrowed = true
		b.n = copy(b.view[:], packets)
	} else {
		b.appendReplies(packets)
		if b.n < len(b.view) {
			w.mu.Lock()
			w.tail = b
			w.mu.Unlock()
		}
	}
	// Both channels cover the entire bounded inventory, including spill.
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
	w.tail = nil
	for _, b := range w.failed {
		w.free <- b
	}
	w.failed = nil
	for b := range w.ready {
		b.reset()
		w.free <- b
	}
	return w.err
}
