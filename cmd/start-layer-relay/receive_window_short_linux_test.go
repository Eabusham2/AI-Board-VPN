//go:build linux && !android

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"

	"router-vpn/internal/directaes"
)

// The sender stalls after the first read. All other copied slots should
// remain usable, even if the GRO socket happens to return ordinary UDP.
func TestQueueShortReads(t *testing.T) {
	for _, width := range []int{1, 2} {
		synctest.Test(t, func(t *testing.T) {
			started, resume := make(chan struct{}), make(chan struct{})
			var packets [][]byte
			w := newReplyWindow(func(batch [][]byte) error {
				if len(packets) == 0 {
					close(started)
					<-resume
				}
				if len(batch) == 0 || len(batch) > directaes.MaxReplyBatch {
					return io.ErrShortWrite
				}
				for _, packet := range batch {
					packets = append(packets, bytes.Clone(packet))
				}
				return nil
			}, func() { t.Error("unexpected interruption") })
			var expected [][]byte
			put := func() error {
				var batch [][]byte
				for range width {
					p := bytes.Repeat([]byte{byte(len(expected) + 1)}, 1250+len(expected)%210)
					expected = append(expected, bytes.Clone(p))
					batch = append(batch, p)
				}
				err := w.enqueue(batch)
				for _, p := range batch {
					clear(p)
				}
				return err
			}
			if err := put(); err != nil {
				t.Fatal(err)
			}
			<-started // no timer or second packet needed for the first send
			const spare = (replyBlockCount - 1) * directaes.MaxReplyBatch
			count := 0
			done := make(chan error, 1)
			go func() {
				for count <= spare {
					if err := put(); err != nil {
						done <- err
						return
					}
					count += width
				}
				done <- nil
			}()
			synctest.Wait()
			t.Logf("read width %d, writer paused, queued %d of %d available slots", width, count, spare)
			if count != spare {
				t.Errorf("read width %d filled %d slots, want %d", width, count, spare)
			}
			close(resume)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if err := w.finish(); err != nil {
				t.Fatal(err)
			}
			if len(packets) != len(expected) {
				t.Fatal("wrong count", len(packets), len(expected))
			}
			for i := range expected {
				if !bytes.Equal(packets[i], expected[i]) {
					t.Fatal("wrong datagram", i)
				}
			}
		})
	}
}

// Force a partial tail, a cross-block append, a full queue and a failed
// in-flight send. The producer must wake, and queued plaintext must be cleared.
func TestQueueShortReadsFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, fail := make(chan struct{}), make(chan struct{})
		interrupted := 0
		w := newReplyWindow(func(batch [][]byte) error {
			close(started)
			<-fail
			return io.ErrShortWrite
		}, func() { interrupted++ })
		pkt := bytes.Repeat([]byte{1}, replyWidth)
		if err := w.enqueue([][]byte{pkt}); err != nil {
			t.Fatal(err)
		}
		<-started
		done := make(chan error, 1)
		pending := 0
		go func() {
			for {
				n := min(5, (replyBlockCount-1)*directaes.MaxReplyBatch-pending)
				if n == 0 {
					break
				}
				batch := [][]byte{pkt, pkt, pkt, pkt, pkt}
				if err := w.enqueue(batch[:n]); err != nil {
					done <- err
					return
				}
				pending += n
			}
			done <- w.enqueue([][]byte{make([]byte, replyWidth+1)})
		}()
		synctest.Wait()
		if pending != (replyBlockCount-1)*directaes.MaxReplyBatch {
			t.Error("early stall", pending)
		}
		close(fail)
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
		if err := w.finish(); !errors.Is(err, io.ErrShortWrite) {
			t.Error(err)
		}
		if interrupted != 1 || len(w.free) != replyBlockCount {
			t.Fatal("lost block or interrupt")
		}
		for range replyBlockCount {
			b := <-w.free
			if b.n != 0 || b.borrowed {
				t.Fatal("unreleased block")
			}
			for i, p := range b.view {
				if p != nil || b.payload[i] != [replyWidth]byte{} {
					t.Fatal("uncleared reply")
				}
			}
		}
	})
}
