package mobiletor

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

type packetInterruptPolicy struct{ DesktopSocketPolicy }

func (packetInterruptPolicy) Current(DesktopSocketCapture, DesktopSocketKernelOwner) bool {
	return true
}

// Hold the read until the broker uses the physical deadline to wake it.
// This runs without opening a network connection or using a clock race.
type packetInterruptSource struct {
	net.PacketConn
	entered, wake chan struct{}
	once          sync.Once
	failure       error
}

func (p *packetInterruptSource) ReadFrom([]byte) (int, net.Addr, error) {
	close(p.entered)
	<-p.wake
	return 0, nil, p.failure
}
func (p *packetInterruptSource) SetDeadline(time.Time) error {
	p.once.Do(func() { close(p.wake) })
	return nil
}
func (p *packetInterruptSource) Close() error { return nil }

func TestDesktopPacketReadInterruption(t *testing.T) {
	deadline := &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
	joined := errors.Join(os.ErrDeadlineExceeded, io.ErrUnexpectedEOF)
	for _, tc := range []struct {
		name string
		err  error
		stop bool
		want error
	}{
		{"shutdown", deadline, true, net.ErrClosed},
		{"bare shutdown", os.ErrDeadlineExceeded, true, net.ErrClosed},
		{"caller deadline", deadline, false, deadline},
		{"other error", io.ErrUnexpectedEOF, true, io.ErrUnexpectedEOF},
		{"multiple errors", joined, true, joined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.Context()
			ctx, cancel := context.WithCancel(parent)
			defer cancel()
			raw := &packetInterruptSource{entered: make(chan struct{}), wake: make(chan struct{}), failure: tc.err}
			broker := &DesktopSocketBroker{ctx: parent, current: func() bool { return true }, policy: packetInterruptPolicy{}}
			s := &desktopSocket{ctx: ctx, cancel: cancel, packet: raw, broker: broker, done: make(chan struct{}), operation: make(chan struct{})}
			close(s.operation)
			broker.sockets = map[*desktopSocket]struct{}{s: {}}
			p := &desktopSocketPacket{socket: s}
			result := make(chan error, 1)
			go func() {
				n, _, err := p.ReadFrom(make([]byte, 64))
				if n != 0 {
					err = errors.New("received bytes after interrupt")
				}
				result <- err
			}()
			select {
			case <-raw.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("read never entered")
			}
			if tc.stop {
				s.stop()
			} else if err := raw.SetDeadline(time.Now()); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-result:
				if got != tc.want {
					t.Errorf("read returned %v, want %v", got, tc.want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("blocked after interrupt")
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			if p.readBuffer != nil {
				t.Fatal("retained packet buffer")
			}
		})
	}
}
