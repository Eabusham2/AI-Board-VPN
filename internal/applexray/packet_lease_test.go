package applexray

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type packetTestLease struct {
	b        []byte
	released atomic.Int32
	done     chan struct{}
}

func (p *packetTestLease) Bytes() []byte { return p.b }
func (p *packetTestLease) Release() {
	if p.released.Add(1) == 1 {
		clear(p.b)
		close(p.done)
	}
}

type packetTestIO struct {
	queue    chan *packetTestLease
	acquired chan bool
	stop     chan struct{}
	once     sync.Once
	write    func([]byte, net.Addr) error
}

func (w *packetTestIO) ReadPacket() ([]byte, net.Addr, error) { panic("lease not used") }
func (w *packetTestIO) ReadPacketLease() (PacketLease, net.Addr, error) {
	select {
	case <-w.stop:
		return nil, nil, net.ErrClosed
	case v := <-w.queue:
		w.acquired <- true
		return v, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 3), Port: 3456}, nil
	}
}
func (w *packetTestIO) WritePacket(b []byte, a net.Addr) error { return w.write(b, a) }
func (w *packetTestIO) Close() error                           { w.once.Do(func() { close(w.stop) }); return nil }
func packetTestDevice() *packetTestIO {
	return &packetTestIO{queue: make(chan *packetTestLease, 32), acquired: make(chan bool, 32), stop: make(chan struct{}), write: func(b []byte, a net.Addr) error { return nil }}
}
func TestPacketLeaseOrderCloseAndQueueTail(t *testing.T) {
	env := packetTestDevice()
	p := NewPacketConn(context.Background(), env)
	defer p.Close()
	leases := make([]*packetTestLease, 18)
	for i := range leases {
		leases[i] = &packetTestLease{b: bytes.Repeat([]byte{byte(i + 1)}, 32), done: make(chan struct{})}
		env.queue <- leases[i]
	}
	_ = p.SetReadDeadline(time.Now().Add(time.Second))
	dst := make([]byte, 32)
	n, a, err := p.ReadFrom(dst)
	if n != len(dst) || err != nil || a.String() != "192.0.2.3:3456" || !bytes.Equal(dst, bytes.Repeat([]byte{1}, 32)) || leases[0].released.Load() != 1 {
		t.Fatal("read did not transfer the first packet exactly once")
	}
	for range leases {
		select {
		case <-env.acquired:
		case <-time.After(time.Second):
			t.Fatal("did not reach queued tail")
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for i, l := range leases {
		select {
		case <-l.done:
			if l.released.Load() != 1 {
				t.Fatal("released twice", i)
			}
		case <-time.After(time.Second):
			t.Fatal("pending lease not released", i)
		}
	}
	if _, _, e := p.ReadFrom(dst); !errors.Is(e, net.ErrClosed) {
		t.Fatal("read on retired session", e)
	}
}
func TestPacketWriteLifetime(t *testing.T) {
	env := packetTestDevice()
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8888}
	body := bytes.Repeat([]byte{91}, 1440)
	var seen atomic.Int32
	env.write = func(b []byte, a net.Addr) error {
		if !bytes.Equal(b, body) || a.String() != peer.String() {
			return errors.New("reused payload or peer")
		}
		if seen.Add(1)%3 == 0 {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	p := NewPacketConn(context.Background(), env)
	defer p.Close()
	var join sync.WaitGroup
	for range 6 {
		join.Add(1)
		go func() {
			defer join.Done()
			for range 20 {
				n, err := p.WriteTo(body, peer)
				if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) || err == nil && n != len(body) || err != nil && n != 0 {
					t.Errorf("write %d %v", n, err)
				}
			}
		}()
	}
	join.Wait()
	if seen.Load() != 120 {
		t.Fatal("lost write")
	}
}
func TestPacketWriteDoesNotRecycleCanceledPayload(t *testing.T) {
	env := packetTestDevice()
	started := make(chan struct{})
	unblock := make(chan struct{})
	result := make(chan bool, 1)
	env.write = func(b []byte, a net.Addr) error {
		close(started)
		<-unblock
		result <- bytes.Equal(b, []byte{7, 8, 9}) && a.String() == "192.0.2.1:53"
		return net.ErrClosed
	}
	p := NewPacketConn(context.Background(), env)
	defer p.Close()
	body := []byte{7, 8, 9}
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 53}
	done := make(chan error, 1)
	go func() { _, err := p.WriteTo(body, peer); done <- err }()
	<-started
	_ = p.SetWriteDeadline(time.Now().Add(-time.Millisecond))
	if !errors.Is(<-done, os.ErrDeadlineExceeded) {
		t.Fatal("deadline not delivered")
	}
	clear(body)
	peer.Port = 54
	close(unblock)
	if !<-result {
		t.Fatal("writer observed modified data or address")
	}
}
