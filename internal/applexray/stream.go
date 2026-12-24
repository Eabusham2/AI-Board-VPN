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
	net.Conn
	transport net.Conn
	bridge    net.Conn
	remote    net.Addr
	done      chan struct{}
	once      sync.Once
	closeErr  error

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
	client, bridge := net.Pipe()
	// Only independent native batches can be queued while their
	// predecessor is still in use. One extra slot permits a ready
	// suffix to be returned without another wakeup or an I/O wait.
	ready := 0
	if pair, ok := transport.(streamBatchPair); ok && pair.IndependentStreamBatches() {
		ready = 1
	}
	conn := &StreamConn{Conn: client, transport: transport, bridge: bridge, remote: remote, done: make(chan struct{}),
		available: make(chan streamRead, ready), consumed: make(chan struct{}, ready+1), changed: make(chan struct{})}
	go func() {
		select {
		case <-owner.Done():
			_ = conn.Close()
		case <-conn.done:
		}
	}()
	go conn.receive()
	go func() { _, _ = io.CopyBuffer(transport, bridge, make([]byte, 32*1024)); _ = conn.Close() }()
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

func (c *StreamConn) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		select {
		case <-c.done:
			return 0, c.readErr
		default:
		}
		c.deadlineMu.Lock()
		due, changed := c.deadline, c.changed
		c.deadlineMu.Unlock()
		if !due.IsZero() && !due.After(time.Now()) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(b) == 0 {
			return 0, nil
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
		if len(c.pending.data) > 0 {
			n := copy(b, c.pending.data)
			c.pending.data = c.pending.data[n:]
			if len(c.pending.data) == 0 {
				c.pending = streamRead{}
				c.consumed <- struct{}{}
			}
			return n, nil
		}
		tick, stop := timer(due)
		select {
		case <-c.done:
			stop()
			return 0, c.readErr
		case <-changed:
		case <-tick:
		case c.pending = <-c.available:
		}
		stop()
		// Recheck closure and deadline. A racing timeout cannot discard data.
	}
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
	return c.Conn.SetWriteDeadline(t)
}
func (c *StreamConn) closeWithReadError(err error) error {
	c.once.Do(func() {
		c.readErr = err
		close(c.done)
		c.readMu.Lock()
		if c.pending.batch != nil {
			c.pending.batch.Release()
		}
		c.pending = streamRead{}
		c.readMu.Unlock()
		_ = c.Conn.Close()
		_ = c.bridge.Close()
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
