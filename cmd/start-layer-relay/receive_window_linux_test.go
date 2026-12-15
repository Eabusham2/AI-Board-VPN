//go:build linux && !android

package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"router-vpn/internal/directaes"
	"sync"
	"testing"
	"time"
)

func TestQueuePausedOrdered(t *testing.T) {
	blocked := make(chan struct{})
	var entries [][]byte
	w := newReplyWindow(func(z [][]byte) error {
		<-blocked
		for _, b := range z {
			entries = append(entries, bytes.Clone(b))
		}
		return nil
	}, func() { panic("unexpected failure") })
	var expected [][]byte
	for i := 0; i < replyBlockCount; i++ {
		var z [][]byte
		for n := 0; n < 8; n++ {
			pkt := bytes.Repeat([]byte{byte(1 + i*8 + n)}, 1280+n)
			expected = append(expected, bytes.Clone(pkt))
			z = append(z, pkt)
		}
		if err := w.enqueue(z); err != nil {
			t.Fatal(err)
		}
		for _, pkt := range z {
			clear(pkt)
		}
	}
	if len(w.free) != 0 {
		t.Fatal("queue accounting")
	}
	close(blocked)
	for _, n := range []int{0, 1, 1536, 1537, 9000, directaes.MaxDatagram, 1500} {
		b := bytes.Repeat([]byte{byte(n + 1)}, n)
		expected = append(expected, bytes.Clone(b))
		if e := w.enqueue([][]byte{b}); e != nil {
			t.Fatal(e)
		}
		clear(b)
	}
	if e := w.finish(); e != nil {
		t.Fatal(e)
	}
	if len(entries) != len(expected) || len(w.free) != replyBlockCount {
		t.Fatal(len(entries))
	}
	for i, b := range entries {
		if !bytes.Equal(b, expected[i]) {
			t.Fatal("corrupt", i)
		}
	}
	for range replyBlockCount {
		b := <-w.free
		if b.n != 0 || b.borrowed {
			t.Fatal("stale slot")
		}
		for j, v := range b.view {
			if v != nil || !bytes.Equal(b.payload[j][:], make([]byte, replyWidth)) {
				t.Fatal("retained plaintext")
			}
		}
	}
}
func TestQueueFailureAndCapacity(t *testing.T) {
	start := make(chan struct{})
	end := make(chan struct{})
	w := newReplyWindow(func(z [][]byte) error { <-start; return io.ErrShortWrite }, func() { close(end) })
	if w.enqueue([][]byte{make([]byte, directaes.MaxDatagram+1)}) == nil || w.enqueue(make([][]byte, directaes.MaxReplyBatch+1)) == nil {
		t.Fatal("oversize accepted")
	}
	for range replyBlockCount {
		if w.enqueue([][]byte{[]byte{1}}) != nil {
			t.Fatal()
		}
	}
	stopped := make(chan error, 1)
	go func() { stopped <- w.enqueue([][]byte{make([]byte, 2048)}) }()
	close(start)
	select {
	case e := <-stopped:
		if !errors.Is(e, net.ErrClosed) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("stuck")
	}
	if e := w.finish(); !errors.Is(e, io.ErrShortWrite) {
		t.Fatal(e)
	}
	<-end
}
func TestQueueLoan(t *testing.T) {
	var done sync.WaitGroup
	done.Add(1)
	release, active := make(chan struct{}), make(chan struct{})
	w := newReplyWindow(func(z [][]byte) error {
		close(active)
		<-release
		if !bytes.Equal(z[0], bytes.Repeat([]byte{1}, 5000)) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}, func() {})
	result := make(chan error, 1)
	go func() {
		defer done.Done()
		buf := bytes.Repeat([]byte{1}, 5000)
		err := w.enqueue([][]byte{buf})
		clear(buf)
		result <- err
	}()
	<-active
	select {
	case <-result:
		t.Fatal("early reuse")
	default:
	}
	close(release)
	if e := <-result; e != nil {
		t.Fatal(e)
	}
	done.Wait()
	if e := w.finish(); e != nil {
		t.Fatal(e)
	}
}
