package applexray

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// The upstream Xray connection has no working deadlines. Writes retain
// their net.Pipe deadline and partial-write behavior. The read worker hands
// over one buffer at a time. A TLS reader can take its header and body from
// that same buffer without waking the worker for each short read.
type StreamConn struct {
	net.Conn
	transport net.Conn
	bridge    net.Conn
	remote    net.Addr
	done      chan struct{}
	once      sync.Once
	closeErr  error

	readMu     sync.Mutex
	pending    []byte
	available  chan []byte
	consumed   chan struct{}
	deadlineMu sync.Mutex
	deadline   time.Time
	changed    chan struct{}
	readErr    error
}

func NewStreamConn(owner context.Context, transport net.Conn, remote net.Addr) *StreamConn {
	client, bridge := net.Pipe()
	conn := &StreamConn{Conn: client, transport: transport, bridge: bridge, remote: remote, done: make(chan struct{}),
		available: make(chan []byte), consumed: make(chan struct{}, 1), changed: make(chan struct{})}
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
	// Only this goroutine may refill the buffer. Do not start another read
	// until the current chunk is consumed, even when Xray can run ahead.
	data := make([]byte, 32<<10)
	for {
		n, err := c.transport.Read(data)
		if n < 0 || n > len(data) {
			n, err = 0, io.ErrUnexpectedEOF
		}
		if n != 0 {
			select {
			case <-c.done:
				return
			case c.available <- data[:n:n]:
			}
			select {
			case <-c.done:
				return
			case <-c.consumed:
			}
		}
		if err != nil {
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
		if len(c.pending) > 0 {
			n := copy(b, c.pending)
			c.pending = c.pending[n:]
			if len(c.pending) == 0 {
				c.pending = nil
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
		_ = c.Conn.Close()
		_ = c.bridge.Close()
		c.closeErr = c.transport.Close()
	})
	return c.closeErr
}
func (c *StreamConn) Close() error         { return c.closeWithReadError(net.ErrClosed) }
func (c *StreamConn) LocalAddr() net.Addr  { return c.transport.LocalAddr() }
func (c *StreamConn) RemoteAddr() net.Addr { return c.remote }
