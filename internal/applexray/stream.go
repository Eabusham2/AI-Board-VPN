package applexray

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// StreamBatch holds one native read. Take copies directly into the caller's
// buffer and reports when the entire batch has been consumed. Release also
// disposes of any unread tail when the session closes.
type StreamBatch interface {
	Take([]byte) (int, bool)
	Release()
}

type streamBatchReader interface {
	ReadStreamBatch() (StreamBatch, error)
}

// Only adapters with two independently owned buffers may read ahead. There
// is one transport reader and at most one unpublished batch. All other
// transports retain the original one-buffer lifetime, even on short reads.
type streamBatchPair interface {
	streamBatchReader
	IndependentStreamBatches() bool
}

// The upstream Xray connection has no working deadlines. The deadline
// worker retains the unread tail until the application resumes or closes.
type streamRead struct {
	data  []byte
	batch StreamBatch
}

type StreamConn struct {
	input     *streamInput
	client    net.Conn
	transport net.Conn
	bridge    net.Conn
	remote    net.Addr
	done      chan struct{}
	once      sync.Once
	closeErr  error

	readSerial sync.Mutex
	vectors    net.Buffers
	readMu     sync.Mutex
	pending    streamRead
	available  chan streamRead
	consumed   chan struct{}
	deadlineMu sync.Mutex
	deadline   time.Time
	changed    chan struct{}
	readErr    error
}

func NewStreamConn(owner context.Context, transport net.Conn, remote net.Addr) *StreamConn {
	// Only independent native batches can be queued while their
	// predecessor is still in use. One extra slot permits a ready
	// suffix to be returned without another wakeup or an I/O wait.
	ready := 0
	if pair, ok := transport.(streamBatchPair); ok && pair.IndependentStreamBatches() {
		ready = 1
	}
	conn := &StreamConn{transport: transport, remote: remote, done: make(chan struct{}),
		available: make(chan streamRead, ready), consumed: make(chan struct{}, ready+1), changed: make(chan struct{})}
	if ready != 0 {
		switch w := transport.(type) {
		case streamInputSource:
			if try := w.RouterVPNStreamInput(); try != nil {
				conn.input = &streamInput{try: try, owner: owner, changed: make(chan struct{})}
			}
		case streamFrameWriter:
			if w.RouterVPNAuthenticatedWriteDeadline() {
				conn.input = &streamInput{owner: owner}
			}
		}
	}
	if conn.input == nil {
		conn.client, conn.bridge = net.Pipe()
	}
	go func() {
		select {
		case <-owner.Done():
			_ = conn.Close()
		case <-conn.done:
		}
	}()
	go conn.receive()
	if conn.bridge != nil {
		go func() { _, _ = io.CopyBuffer(transport, conn.bridge, make([]byte, 32*1024)); _ = conn.Close() }()
	}
	return conn
}

func (c *StreamConn) receive() {
	// Native Xray already owns a batch. Only ordinary net.Conn transports
	// need the intermediate read buffer.
	reader, _ := c.transport.(streamBatchReader)
	// At most two native buffers can be on loan. Retire them in
	// order before reusing their slots or publishing a terminal error.
	outstanding := 0
	wait := func() bool {
		select {
		case <-c.done:
			return false
		case <-c.consumed:
			outstanding--
			return true
		}
	}
	if cap(c.available) > 0 {
		// A send racing close can still win a buffered slot. Only this
		// producer can fill it, so cleanup after the final send is safe.
		defer func() {
			select {
			case item := <-c.available:
				item.batch.Release()
			default:
			}
		}()
	}
	var data []byte
	if reader == nil {
		data = make([]byte, 32<<10)
	}
	for {
		if outstanding == cap(c.consumed) && !wait() {
			return
		}
		var item streamRead
		var err error
		if reader != nil {
			item.batch, err = reader.ReadStreamBatch()
		} else {
			var n int
			n, err = c.transport.Read(data)
			if n < 0 || n > len(data) {
				n, err = 0, io.ErrUnexpectedEOF
			}
			item.data = data[:n:n]
		}
		if item.batch != nil || len(item.data) != 0 {
			select {
			case <-c.done:
				if item.batch != nil {
					item.batch.Release()
				}
				return
			case c.available <- item:
			}
			outstanding++
		}
		if err != nil {
			for outstanding > 0 {
				if !wait() {
					return
				}
			}
			c.closeWithReadError(err)
			return
		}
		select {
		case <-c.done:
			return
		default:
		}
	}
}

// awaitLocked checks a current deadline both before and after waiting.
// A racing timeout leaves the original pending bytes for the next read.
func (c *StreamConn) awaitLocked(empty bool) (time.Time, <-chan struct{}, error) {
	for {
		select {
		case <-c.done:
			return time.Time{}, nil, c.readErr
		default:
		}
		c.deadlineMu.Lock()
		due, changed := c.deadline, c.changed
		c.deadlineMu.Unlock()
		if !due.IsZero() && !due.After(time.Now()) {
			return time.Time{}, nil, os.ErrDeadlineExceeded
		}
		if empty || c.pending.batch != nil || len(c.pending.data) != 0 {
			return due, changed, nil
		}
		tick, stop := timer(due)
		select {
		case <-c.done:
			stop()
			return time.Time{}, nil, c.readErr
		case <-changed:
		case <-tick:
		case c.pending = <-c.available:
		}
		stop()
		// Recheck closure and deadline. A racing timeout cannot discard data.
	}
}
func (c *StreamConn) Read(b []byte) (int, error) {
	c.readSerial.Lock()
	defer c.readSerial.Unlock()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	due, changed, err := c.awaitLocked(len(b) == 0)
	if err != nil || len(b) == 0 {
		return 0, err
	}
	if batch := c.pending.batch; batch != nil {
		n, drained := batch.Take(b)
		if !drained {
			return n, nil
		}
		batch.Release()
		c.pending = streamRead{}
		c.consumed <- struct{}{}
		if n < len(b) && cap(c.available) != 0 {
			// Never wait for more data. Take only the already queued
			// batch under the same read deadline. Leave any tail pinned.
			select {
			case <-c.done:
			case <-changed:
			case c.pending = <-c.available:
				select {
				case <-c.done:
					return n, nil
				case <-changed:
					return n, nil
				default:
				}
				if !due.IsZero() && !due.After(time.Now()) {
					return n, nil
				}
				m, done := c.pending.batch.Take(b[n:])
				n += m
				if done {
					c.pending.batch.Release()
					c.pending = streamRead{}
					c.consumed <- struct{}{}
				}
			default:
			}
		}
		return n, nil
	}
	n := copy(b, c.pending.data)
	c.pending.data = c.pending.data[n:]
	if len(c.pending.data) == 0 {
		c.pending = streamRead{}
		c.consumed <- struct{}{}
	}
	return n, nil

}

// A native stream owns the buffers until Release. Only a synchronous
// destination may borrow them. The net.Buffers descriptors are private to
// this reader because WriteTo consumes its slice as bytes are accepted.
type tcpRecord interface {
	StreamBatch
	AppendStreamBuffers(net.Buffers) net.Buffers
}

// RouterVPNWriteReadyTCP transfers one native read and, when already
// ready, its independent successor. The consumer never sees a descriptor
// for either physical socket. Ordinary reads and this call share one
// ordered cursor, including a partially consumed first record.
func (c *StreamConn) RouterVPNWriteReadyTCP(write func(net.Buffers) (int64, error)) (int64, bool, error) {
	if cap(c.available) == 0 || write == nil {
		return 0, false, nil
	}
	c.readSerial.Lock()
	defer c.readSerial.Unlock()
	c.readMu.Lock()
	due, changed, err := c.awaitLocked(false)
	if err != nil {
		c.readMu.Unlock()
		return 0, true, err
	}
	first, ok := c.pending.batch.(tcpRecord)
	if !ok {
		c.readMu.Unlock()
		return 0, false, nil
	}
	c.pending = streamRead{}
	var second tcpRecord
	select {
	case item := <-c.available:
		c.pending = item
		select {
		case <-c.done:
		case <-changed:
		default:
			if due.IsZero() || time.Now().Before(due) {
				if ready, ok := item.batch.(tcpRecord); ok {
					second = ready
					c.pending = streamRead{}
				}
			}
		}
	default:
	}
	// Release the close-side lock before the potentially blocking write.
	// Neither detached slot is reusable until the producer gets its
	// acknowledgment. Concurrent Close owns only the unread remainder.
	c.readMu.Unlock()
	v := first.AppendStreamBuffers(c.vectors[:0])
	if second != nil {
		v = second.AppendStreamBuffers(v)
	}
	defer func() {
		clear(v)
		if cap(v) <= 64 {
			c.vectors = v[:0]
		} else {
			c.vectors = nil
		}
		first.Release()
		c.consumed <- struct{}{}
		if second != nil {
			second.Release()
			c.consumed <- struct{}{}
		}
	}()
	var expected int64
	for _, part := range v {
		expected += int64(len(part))
	}
	if expected == 0 {
		return 0, true, io.ErrNoProgress
	}
	written, err := write(v)
	if written < 0 || written > expected {
		return 0, true, io.ErrShortWrite
	}
	if err == nil && written != expected {
		err = io.ErrShortWrite
	}
	return written, true, err
}

func (c *StreamConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	c.deadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}
func (c *StreamConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *StreamConn) closeWithReadError(err error) error {
	c.once.Do(func() {
		c.readErr = err
		c.stopInput()
		c.readMu.Lock()
		if c.pending.batch != nil {
			c.pending.batch.Release()
		}
		c.pending = streamRead{}
		c.readMu.Unlock()
		if c.bridge != nil {
			_ = c.client.Close()
			_ = c.bridge.Close()
		}
		c.closeErr = c.transport.Close()
	})
	return c.closeErr
}

// StreamDone lets the owner of an existing deadline adapter follow its
// terminal read or Close without adding a second read and write bridge.
func (c *StreamConn) StreamDone() <-chan struct{} { return c.done }

func (c *StreamConn) Close() error         { return c.closeWithReadError(net.ErrClosed) }
func (c *StreamConn) LocalAddr() net.Addr  { return c.transport.LocalAddr() }
func (c *StreamConn) RemoteAddr() net.Addr { return c.remote }

// A native queue can report that it copied one whole chunk, or return the
// channels that signal room and closure, with no bytes transferred. Xray's
// public net.Conn deadline methods are stubs. Never use them for admission.
type streamInputSource interface {
	RouterVPNStreamInput() func([]byte) (<-chan struct{}, <-chan struct{}, error)
}

// Only the authenticated WebSocket adapter has a write deadline and no
// read deadline. Its Write must still go through the complete cipher owner.
type streamFrameWriter interface {
	RouterVPNAuthenticatedWriteDeadline() bool
}

type streamInput struct {
	try      func([]byte) (<-chan struct{}, <-chan struct{}, error)
	owner    context.Context
	serial   sync.Mutex
	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{}
	inFrame  bool
}

func (c *StreamConn) SetWriteDeadline(t time.Time) error {
	s := c.input
	if s == nil {
		return c.client.SetWriteDeadline(t)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	if s.try == nil {
		if err := c.transport.SetWriteDeadline(t); err != nil {
			return err
		}
	} else {
		close(s.changed)
		s.changed = make(chan struct{})
	}
	s.deadline = t
	return nil
}

// Fence admission against Close. Do not wait for a writer blocked on the
// peer. Interrupt an unfinished encrypted frame before retiring its owner.
func (c *StreamConn) stopInput() {
	if s := c.input; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		close(c.done)
		if s.inFrame {
			_ = c.transport.SetWriteDeadline(time.Now())
		}
		return
	}
	close(c.done)
}

// Keep the previous bridge's 32 KiB upper bound, including on mux frames.
// A timeout before admission leaves the stream usable. A partial encrypted
// frame cannot be retried safely, so an actual writer error is terminal.
func (c *StreamConn) Write(b []byte) (int, error) {
	s := c.input
	if s == nil {
		return c.client.Write(b)
	}
	s.serial.Lock()
	defer s.serial.Unlock()
	n := 0
	for {
		s.mu.Lock()
		select {
		case <-c.done:
			s.mu.Unlock()
			return n, net.ErrClosed
		default:
		}
		if s.owner.Err() != nil {
			s.mu.Unlock()
			return n, net.ErrClosed
		}
		deadline, changed := s.deadline, s.changed
		if !deadline.IsZero() && !deadline.After(time.Now()) {
			s.mu.Unlock()
			return n, os.ErrDeadlineExceeded
		}
		if n == len(b) {
			s.mu.Unlock()
			return n, nil
		}
		end := n + min(len(b)-n, 32<<10)
		if s.try == nil {
			s.inFrame = true
			s.mu.Unlock()
			m, err := c.transport.Write(b[n:end])
			if m < 0 || m > end-n {
				m, err = 0, io.ErrShortWrite
			}
			n += m
			if err == nil && n != end {
				err = io.ErrShortWrite
			}
			if err != nil {
				_ = c.Close()
				return n, err
			}
			s.mu.Lock()
			s.inFrame = false
			s.mu.Unlock()
		} else {
			ready, closed, err := s.try(b[n:end])
			s.mu.Unlock()
			if err != nil {
				_ = c.Close()
				return n, err
			}
			if ready != nil {
				tick, stop := timer(deadline)
				select {
				case <-ready:
				case <-tick:
				case <-changed:
				case <-c.done:
					stop()
					return n, net.ErrClosed
				case <-closed:
					stop()
					_ = c.Close()
					return n, io.ErrClosedPipe
				case <-s.owner.Done():
					stop()
					return n, net.ErrClosed
				}
				stop()
				// Ignore stale wakeups. Retry the identical unaccepted suffix only
				// after checking the current deadline and both lifetime guards.
				continue
			}
			n = end
		}
		if n == len(b) {
			return n, nil
		}
	}
}
