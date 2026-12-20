package applexray

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestStreamHeaderAndBodyDeadline(t *testing.T) {
	wire, peer := net.Pipe()
	defer peer.Close()
	c := NewStreamConn(context.Background(), wire, wire.RemoteAddr())
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("framed reply "), 2150)
	sent := make(chan error, 1)
	go func() { _, err := peer.Write(payload); sent <- err }()
	b := make([]byte, len(payload))
	if _, e := io.ReadFull(c, b[:2]); e != nil {
		t.Fatal(e)
	}
	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, e := c.Read(b[2:]); n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(n, e)
	}
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for start := 2; start < len(b); {
		n, e := c.Read(b[start:min(len(b), start+343)])
		if e != nil || n == 0 {
			t.Fatal(n, e)
		}
		start += n
	}
	if !bytes.Equal(b, payload) {
		t.Fatal("short-read ordering")
	}
	if e := <-sent; e != nil {
		t.Fatal(e)
	}
	if err := c.SetWriteDeadline(time.Now().Add(-1)); err != nil {
		t.Fatal(err)
	}
	if n, e := c.Write(b[:2]); n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(n, e)
	}
}
func TestStreamBlockedReaderRetires(t *testing.T) {
	wire, peer := net.Pipe()
	defer peer.Close()
	owner, stop := context.WithCancel(context.Background())
	defer stop()
	c := NewStreamConn(owner, wire, wire.RemoteAddr())
	defer c.Close()
	done := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 128)); done <- err }()
	if err := c.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked deadline")
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	var w sync.WaitGroup
	for i := 0; i < 4; i++ {
		w.Add(1)
		go func() {
			defer w.Done()
			if _, err := c.Read(make([]byte, 1)); err == nil {
				t.Error("data after cancellation")
			}
		}()
	}
	stop()
	w.Wait()
	if err := c.SetDeadline(time.Now()); err == nil {
		t.Fatal("accepted a stale deadline")
	}
}

type finalChunk struct {
	net.Conn
	data  []byte
	mu    sync.Mutex
	reads int
}

func (f *finalChunk) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reads != 0 {
		return 0, io.EOF
	}
	f.reads++
	return copy(p, f.data), io.EOF
}
func TestStreamFinalRead(t *testing.T) {
	wire, peer := net.Pipe()
	defer peer.Close()
	payload := bytes.Repeat([]byte{0x42}, 1476)
	f := &finalChunk{Conn: wire, data: payload}
	c := NewStreamConn(context.Background(), f, f.RemoteAddr())
	defer c.Close()
	buf := make([]byte, 171)
	var data []byte
	for {
		n, err := c.Read(buf)
		data = append(data, buf[:n]...)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			break
		}
	}
	if !bytes.Equal(data, payload) {
		t.Fatal("terminal record truncated")
	}
}
func TestStreamSlowReaderBackPressure(t *testing.T) {
	wire, peer := net.Pipe()
	defer peer.Close()
	owner, stop := context.WithCancel(context.Background())
	defer stop()
	c := NewStreamConn(owner, wire, wire.RemoteAddr())
	defer c.Close()
	sent := make(chan error, 2)
	go func() {
		for i := 0; i < 2; i++ {
			_, err := peer.Write(make([]byte, 4096))
			sent <- err
		}
	}()
	if _, err := c.Read(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	select {
	case <-sent:
		t.Fatal("read ahead past the current chunk")
	case <-time.After(time.Millisecond * 3):
	}
	stop()
	select {
	case err := <-sent:
		if err == nil {
			t.Fatal("published second record after cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("stalled shutdown")
	}
}
