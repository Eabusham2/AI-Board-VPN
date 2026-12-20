package directaes

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"
)

// Owner limits both pending and established links to the current network
// generation. A reset cannot publish a late handshake on a replacement path.
type Owner struct {
	mu         sync.Mutex
	parent     context.Context
	generation context.Context
	revoke     context.CancelFunc
	key        [32]byte
	active     map[*ownedLink]struct{}
	pending    int
	opening    sync.WaitGroup
	retired    bool
	done       chan struct{}
	err        error
}

func NewOwner(parent context.Context, key [32]byte) *Owner {
	ctx, cancel := context.WithCancel(parent)
	o := &Owner{parent: parent, generation: ctx, revoke: cancel, key: key, active: make(map[*ownedLink]struct{}), done: make(chan struct{})}
	go func() {
		select {
		case <-parent.Done():
			o.Close()
		case <-o.done:
		}
	}()
	return o
}

// Dial accepts only a caller-owned protected dial function. No OS dial or
// fallback is available inside the encrypted layer.
func (o *Owner) Dial(ctx context.Context, datagram bool, port uint16, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if ctx == nil || dial == nil || port == 0 {
		return nil, errors.New("invalid direct AES dial request")
	}
	o.mu.Lock()
	if o.retired || o.generation.Err() != nil || len(o.active)+o.pending >= 256 {
		o.mu.Unlock()
		return nil, net.ErrClosed
	}
	generation, key := o.generation, o.key
	o.pending++
	o.opening.Add(1)
	o.mu.Unlock()
	defer o.opening.Done()
	defer clear(key[:])
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(generation, cancel)
	defer stop()
	raw, err := dial(setup)
	if raw == nil && err == nil {
		err = errors.New("missing direct AES physical socket")
	}
	var secured net.Conn
	if err == nil {
		if datagram {
			// Bind the signal to the owner's graph even when the inner transport
			// supplied an independent dial context. Keep its deadline and cancellation.
			if o.parent.Value(packetExitKey{}) == true {
				setup = WithPacketExit(setup)
			}
			if pressure, ok := o.parent.Value(pressureKey{}).(*queuePressure); ok {
				setup = context.WithValue(setup, pressureKey{}, pressure)
			}
		}
		secured, err = Open(setup, Prefix(raw, datagram), key, datagram, port)
	} else if raw != nil {
		_ = raw.Close()
	}
	o.mu.Lock()
	o.pending--
	if err != nil || setup.Err() != nil || o.retired || o.generation != generation || generation.Err() != nil {
		o.mu.Unlock()
		if secured != nil {
			_ = secured.Close()
		}
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
	c := &ownedLink{Conn: secured, owner: o, generation: generation}
	o.active[c] = struct{}{}
	o.mu.Unlock()
	return c, nil
}
func (o *Owner) Reset()       { _ = o.finish(false) }
func (o *Owner) Close() error { return o.finish(true) }
func (o *Owner) finish(final bool) error {
	o.mu.Lock()
	if o.retired {
		done := o.done
		o.mu.Unlock()
		<-done
		return o.err
	}
	o.revoke()
	if final {
		o.retired = true
		clear(o.key[:])
	} else {
		o.generation, o.revoke = context.WithCancel(o.parent)
	}
	links := make([]*ownedLink, 0, len(o.active))
	for c := range o.active {
		links = append(links, c)
	}
	o.mu.Unlock()
	var errs []error
	for _, c := range links {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	err := errors.Join(errs...)
	if final {
		o.opening.Wait()
		o.err = err
		close(o.done)
	}
	return err
}

type ownedLink struct {
	net.Conn
	owner      *Owner
	generation context.Context
	once       sync.Once
	err        error
}

func (c *ownedLink) Read(p []byte) (int, error) {
	if c.generation.Err() != nil {
		return 0, net.ErrClosed
	}
	n, err := c.Conn.Read(p)
	if c.generation.Err() != nil {
		return 0, net.ErrClosed
	}
	return n, err
}
func (c *ownedLink) Write(p []byte) (int, error) {
	if c.generation.Err() != nil {
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}
func (c *ownedLink) CloseWrite() error {
	if c.generation.Err() != nil {
		return net.ErrClosed
	}
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.New("direct AES datagrams have no write half")
}
func (c *ownedLink) Close() error {
	c.once.Do(func() {
		c.err = c.Conn.Close()
		// The physical owner can finish first during cancellation. TLS then
		// reports ErrClosed while attempting its final close_notify. Only
		// that single cause is benign after revocation. Unwrap deliberately
		// stops at a joined error so a second cleanup failure stays visible.
		if _, tlsStream := c.Conn.(*tls.Conn); tlsStream && c.generation.Err() != nil {
			for cause := c.err; cause != nil; cause = errors.Unwrap(cause) {
				if cause == net.ErrClosed {
					c.err = nil
					break
				}
			}
		}
		c.owner.mu.Lock()
		delete(c.owner.active, c)
		c.owner.mu.Unlock()
	})
	return c.err
}

// RouterVPNDirectUDPOverhead reports the larger of request and reply
// expansion, only for authenticated v2 datagrams bound to a service.
// The request also carries the version prefix and the service selector.
func (c *ownedLink) RouterVPNDirectUDPOverhead() int {
	link, ok := c.Conn.(*packetLink)
	if !ok || link.data == nil || link.client == nil || link.port == 0 || link.legacy {
		return 0
	}
	return PacketOverhead + len(PacketPreface) + 2
}
