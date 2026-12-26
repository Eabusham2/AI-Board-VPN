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

// Native batches must stay pinned across reads, deadlines and cancellation.
type ownedTestChunk struct {
	data     []byte
	released chan struct{}
}

func (b *ownedTestChunk) Take(p []byte) (int, bool) {
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, len(b.data) == 0
}
func (b *ownedTestChunk) Release() { close(b.released) }

type batchTestTransport struct {
	net.Conn
	input chan *ownedTestChunk
	quit  chan struct{}
	reads chan struct{}
	taken chan struct{}
}

func (r *batchTestTransport) Read([]byte) (int, error) {
	panic("native batch copied through a stream buffer")
}
func (r *batchTestTransport) ReadStreamBatch() (StreamBatch, error) {
	select {
	case r.reads <- struct{}{}:
	case <-r.quit:
		return nil, net.ErrClosed
	}
	select {
	case b, ok := <-r.input:
		if !ok {
			return nil, io.EOF
		}
		if r.taken != nil {
			close(r.taken)
		}
		return b, nil
	case <-r.quit:
		return nil, net.ErrClosed
	}
}
func (r *batchTestTransport) Close() error { close(r.quit); return r.Conn.Close() }

func TestStreamNativeBatchLifetime(t *testing.T) {
	for _, abort := range []bool{false, true} {
		wire, peer := net.Pipe()
		transport := &batchTestTransport{Conn: wire, input: make(chan *ownedTestChunk, 1), quit: make(chan struct{}), reads: make(chan struct{}, 3)}
		c := NewStreamConn(t.Context(), transport, wire.RemoteAddr())
		data := bytes.Repeat([]byte("native batch"), 8192)
		first := &ownedTestChunk{data: data, released: make(chan struct{})}
		transport.input <- first
		close(transport.input)
		buf := make([]byte, len(data))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, e := io.ReadFull(c, buf[:3]); e != nil {
			t.Fatal(e)
		}
		<-transport.reads
		_ = c.SetReadDeadline(time.Now().Add(-time.Second))
		if n, e := c.Read(buf[3:]); n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal("deadline lost", n, e)
		}
		select {
		case <-first.released:
			t.Fatal("premature release")
		case <-transport.reads:
			t.Fatal("reader outran consumer")
		default:
		}
		if !abort {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.ReadFull(c, buf[3:]); err != nil || !bytes.Equal(buf, data) {
				t.Fatal("wrong bytes", err)
			}
			if n, err := c.Read(buf[:2]); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("wrong terminal", n, err)
			}
		}
		_ = c.Close()
		_ = peer.Close()
		select {
		case <-first.released:
		case <-time.After(time.Second):
			t.Fatal("lost outstanding batch")
		}
	}
}
func TestStreamCloseBeforeFirstBatch(t *testing.T) {
	wire, peer := net.Pipe()
	defer peer.Close()
	r := &batchTestTransport{Conn: wire, taken: make(chan struct{}), input: make(chan *ownedTestChunk, 1), quit: make(chan struct{}), reads: make(chan struct{}, 2)}
	c := NewStreamConn(t.Context(), r, wire.RemoteAddr())
	first := &ownedTestChunk{data: []byte("pending"), released: make(chan struct{})}
	r.input <- first
	<-r.reads
	select {
	case <-r.taken:
	case <-time.After(2 * time.Second):
		t.Fatal("worker never took batch")
	}
	_ = c.Close()
	select {
	case <-first.released:
	case <-time.After(time.Second):
		t.Fatal("undelivered batch leaked")
	}
}

type pairedBatchReader struct{ *batchTestTransport }

func (*pairedBatchReader) IndependentStreamBatches() bool { return true }

func TestStreamIndependentBatchOrder(t *testing.T) {
	for _, abort := range []bool{false, true} {
		wire, peer := net.Pipe()
		source := &pairedBatchReader{&batchTestTransport{Conn: wire, input: make(chan *ownedTestChunk), reads: make(chan struct{}, 4), quit: make(chan struct{})}}
		c := NewStreamConn(t.Context(), source, wire.RemoteAddr())
		chunks := [3]*ownedTestChunk{}
		for i := range chunks {
			chunks[i] = &ownedTestChunk{data: bytes.Repeat([]byte{byte('a' + i)}, 65535+i), released: make(chan struct{})}
		}
		wait := func(ch <-chan struct{}) {
			t.Helper()
			select {
			case <-ch:
			case <-time.After(time.Second):
				t.Fatal("stalled native transfer")
			}
		}
		offer := func(i int) {
			t.Helper()
			wait(source.reads)
			select {
			case source.input <- chunks[i]:
			case <-time.After(time.Second):
				t.Fatal("blocked prefetch")
			}
		}
		offer(0)
		buf := make([]byte, 1)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, e := c.Read(buf); n != 1 || e != nil || buf[0] != 'a' {
			t.Fatal(n, e)
		}
		// A one-byte consumer has not released the first loan, but the
		// second native read must be possible. A third must still be blocked.
		offer(1)
		select {
		case <-source.reads:
			t.Fatal("more than one pending batch")
		default:
		}
		c.SetReadDeadline(time.Now().Add(-time.Second))
		if n, e := c.Read(buf); n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(n, e)
		}
		if abort {
			c.Close()
			wait(chunks[0].released)
			wait(chunks[1].released)
		} else {
			c.SetReadDeadline(time.Now().Add(3 * time.Second))
			for i := 0; i < len(chunks); i++ {
				if i == 2 {
					offer(2)
					close(source.input)
				}
				n := 65535 + i
				if i == 0 {
					n--
				}
				b := make([]byte, n)
				if _, e := io.ReadFull(c, b); e != nil || !bytes.Equal(b, bytes.Repeat([]byte{byte('a' + i)}, n)) {
					t.Fatalf("batch %d: %v", i, e)
				}
				wait(chunks[i].released)
			}
			if n, e := c.Read(buf); n != 0 || !errors.Is(e, io.EOF) {
				t.Fatal(n, e)
			}
		}
		c.Close()
		peer.Close()
	}
}

func TestStreamReturnAvailableSuffix(t *testing.T) {
	for _, stop := range []bool{false, true} {
		client, peer := net.Pipe()
		tr := &pairedBatchReader{&batchTestTransport{Conn: client, input: make(chan *ownedTestChunk, 2), reads: make(chan struct{}, 4), quit: make(chan struct{})}}
		first := &ownedTestChunk{data: []byte("abcdef"), released: make(chan struct{})}
		tail := &ownedTestChunk{data: []byte("ghij"), released: make(chan struct{})}
		tr.input <- first
		tr.input <- tail
		close(tr.input)
		c := NewStreamConn(t.Context(), tr, client.RemoteAddr())
		t.Cleanup(func() { c.Close(); peer.Close() })
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 7)
		if n, e := c.Read(buf[:1]); n != 1 || e != nil || buf[0] != 'a' {
			t.Fatal(n, e)
		}
		until := time.Now().Add(time.Second)
		for len(c.available) == 0 && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if len(c.available) != 1 {
			t.Fatal("ready native data still blocked behind previous loan")
		}
		if stop {
			c.Close()
		} else {
			c.SetReadDeadline(time.Now().Add(-time.Second))
			if n, e := c.Read(buf); n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
				t.Fatal("deadline lost", n, e)
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			if n, e := c.Read(buf); n != 7 || e != nil || string(buf) != "bcdefgh" {
				t.Fatal("ready tail split", n, e, string(buf))
			}
			select {
			case <-tail.released:
				t.Fatal("partial tail returned early")
			default:
			}
			if n, e := c.Read(buf); n != 2 || e != nil || string(buf[:n]) != "ij" {
				t.Fatal(n, e)
			}
			if n, e := c.Read(buf); n != 0 || !errors.Is(e, io.EOF) {
				t.Fatal("lost terminal error", n, e)
			}
		}
		for _, item := range []*ownedTestChunk{first, tail} {
			select {
			case <-item.released:
			case <-time.After(time.Second):
				t.Fatal("native loan leaked")
			}
		}
	}
}

type readyStreamTest interface {
	RouterVPNWriteReadyTCP(func(net.Buffers) (int64, error)) (int64, bool, error)
}

func (b *ownedTestChunk) AppendStreamBuffers(v net.Buffers) net.Buffers {
	for part := b.data; len(part) > 0; {
		n := min(len(part), 8192)
		v = append(v, part[:n:n])
		part = part[n:]
	}
	return v
}

func TestNativeTCPRecordTransfer(t *testing.T) {
	front, back := net.Pipe()
	defer back.Close()
	src := &batchTestTransport{Conn: front, input: make(chan *ownedTestChunk, 2), quit: make(chan struct{}), reads: make(chan struct{}, 3)}
	c := NewStreamConn(t.Context(), &pairedBatchReader{src}, front.RemoteAddr())
	defer c.Close()
	out, ok := any(c).(readyStreamTest)
	if !ok {
		t.Fatal("native stream has no whole-record transfer")
	}
	data := bytes.Repeat([]byte("abcdefgh"), 11001)
	item := &ownedTestChunk{data: data, released: make(chan struct{})}
	src.input <- item
	var prefix [7]byte
	if _, e := io.ReadFull(c, prefix[:]); e != nil {
		t.Fatal(e)
	}
	if err := c.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, ok, e := out.RouterVPNWriteReadyTCP(func(net.Buffers) (int64, error) { t.Fatal("expired read forwarded bytes"); return 0, nil }); !ok || n != 0 || !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal(n, ok, e)
	}
	if err := c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	second := &ownedTestChunk{data: []byte("tail"), released: make(chan struct{})}
	src.input <- second
	close(src.input)
	timeout := time.After(time.Second)
	for len(c.available) == 0 {
		select {
		case <-timeout:
			t.Fatal("second ready record missing")
		case <-time.After(time.Millisecond):
		}
	}
	got := 0
	n, handled, e := out.RouterVPNWriteReadyTCP(func(v net.Buffers) (int64, error) {
		select {
		case <-item.released:
			t.Fatal("released before write")
		default:
		}
		for _, part := range v {
			if got < len(data)-7 && &part[0] != &data[7+got] {
				t.Fatal("flat copy")
			}
			got += len(part)
		}
		if string(v[len(v)-1]) != "tail" {
			t.Fatal("already available tail was split")
		}
		// net.Buffers.WriteTo may overwrite the descriptors it owns.
		clear(v)
		return int64(got), nil
	})
	if !handled || e != nil || n != int64(len(data)-7+4) || int(n) != got {
		t.Fatal(n, got, handled, e)
	}
	for _, b := range []*ownedTestChunk{item, second} {
		select {
		case <-b.released:
		case <-time.After(time.Second):
			t.Fatal("lost release")
		}
	}
	if n, ok, e = out.RouterVPNWriteReadyTCP(func(net.Buffers) (int64, error) { t.Fatal("phantom batch"); return 0, nil }); !ok || n != 0 || !errors.Is(e, io.EOF) {
		t.Fatal(n, ok, e)
	}
}

func TestNativeTCPRecordCloseAndShortWrite(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		front, back := net.Pipe()
		src := &batchTestTransport{Conn: front, input: make(chan *ownedTestChunk, 1), quit: make(chan struct{}), reads: make(chan struct{}, 3)}
		c := NewStreamConn(t.Context(), &pairedBatchReader{src}, front.RemoteAddr())
		out, ok := any(c).(readyStreamTest)
		if !ok {
			t.Fatal("native stream missing")
		}
		chunk := &ownedTestChunk{data: []byte("stable"), released: make(chan struct{})}
		src.input <- chunk
		n, used, err := out.RouterVPNWriteReadyTCP(func(v net.Buffers) (int64, error) {
			if cancel {
				closed := make(chan struct{})
				go func() { _ = c.Close(); close(closed) }()
				select {
				case <-closed:
				case <-time.After(time.Second):
					t.Fatal("Close blocked behind downstream socket")
				}
				select {
				case <-chunk.released:
					t.Fatal("close recycled in-flight data")
				default:
				}
				if string(v[0]) != "stable" {
					t.Fatal("bytes changed")
				}
				return 2, net.ErrClosed
			}
			return 2, nil
		})
		want := io.ErrShortWrite
		if cancel {
			want = net.ErrClosed
		}
		if !used || n != 2 || !errors.Is(err, want) {
			t.Fatal(used, n, err)
		}
		select {
		case <-chunk.released:
		case <-time.After(time.Second):
			t.Fatal("missing transfer release")
		}
		_ = c.Close()
		_ = back.Close()
	}
}

func TestNativeTCPScalarFallback(t *testing.T) {
	a, b := net.Pipe()
	c := NewStreamConn(t.Context(), a, a.RemoteAddr())
	defer c.Close()
	defer b.Close()
	out, ok := any(c).(readyStreamTest)
	if !ok {
		t.Fatal("missing API")
	}
	n, handled, e := out.RouterVPNWriteReadyTCP(func(net.Buffers) (int64, error) { t.Fatal("unexpected invocation"); return 0, nil })
	if n != 0 || handled || e != nil {
		t.Fatal(n, handled, e)
	}
	go func() { _, _ = b.Write([]byte("ok")) }()
	var v [2]byte
	if _, e := io.ReadFull(c, v[:]); e != nil || string(v[:]) != "ok" {
		t.Fatal(e, v)
	}
}

// The dispatcher owns admission. The old bridge could report a successful
// write as soon as its worker read a chunk, before the transport accepted it.
type pressuredStream struct {
	*pairedBatchReader
	try func([]byte) (<-chan struct{}, <-chan struct{}, error)
}

func (w *pressuredStream) RouterVPNStreamInput() func([]byte) (<-chan struct{}, <-chan struct{}, error) {
	return w.try
}

func TestStreamPendingAdmission(t *testing.T) {
	for _, end := range []string{"move deadline", "owner", "close", "queue closed", "resume"} {
		t.Run(end, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			a, b := net.Pipe()
			defer b.Close()
			waiting, closed, ready := make(chan struct{}, 8), make(chan struct{}), make(chan struct{})
			var got bytes.Buffer
			wire := &pressuredStream{
				pairedBatchReader: &pairedBatchReader{&batchTestTransport{Conn: a, quit: make(chan struct{}), reads: make(chan struct{}, 2)}},
				try: func(p []byte) (<-chan struct{}, <-chan struct{}, error) {
					select {
					case <-ready:
						got.Write(p)
						return nil, nil, nil
					default:
						waiting <- struct{}{}
						return ready, closed, nil
					}
				},
			}
			c := NewStreamConn(ctx, wire, b.RemoteAddr())
			defer c.Close()
			if err := c.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			type result struct {
				n   int
				err error
			}
			replies := make(chan result, 2)
			write := func() { n, err := c.Write([]byte("ordered")); replies <- result{n, err} }
			go write()
			select {
			case <-waiting:
			case <-time.After(time.Second):
				t.Fatal("missing admission")
			}
			go write()
			switch end {
			case "move deadline":
				if err := c.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
					t.Fatal(err)
				}
			case "owner":
				cancel()
			case "close":
				c.Close()
			case "queue closed":
				close(closed)
			case "resume":
				if err := c.SetWriteDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
				close(ready)
			}
			for range 2 {
				select {
				case r := <-replies:
					if end == "resume" {
						if r.n != 7 || r.err != nil {
							t.Fatal(r.n, r.err)
						}
					} else if r.n != 0 || r.err == nil || end == "move deadline" && !errors.Is(r.err, os.ErrDeadlineExceeded) {
						t.Fatal(end, r.n, r.err)
					}
				case <-time.After(time.Second):
					t.Fatal("writer retained after " + end)
				}
			}
			if end == "resume" {
				if got.String() != "orderedordered" {
					t.Fatal("lost or repeated input")
				}
			} else if got.Len() != 0 {
				t.Fatal("unadmitted bytes")
			}
			c.Close()
			if n, err := c.Write([]byte{42}); n != 0 || err == nil {
				t.Fatal("accepted after close")
			}
		})
	}
}
