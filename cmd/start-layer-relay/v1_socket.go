package main

import (
	"net"
	"sync"
	"time"

	"router-vpn/internal/directaes"
)

// The previous authenticated DTLS protocol has its own Pion listener. Only
// sharedUDP reads the physical socket, and ownership never transfers to v1.
type v1Socket struct {
	socket      *net.UDPConn
	done        chan struct{}
	once        sync.Once
	free, queue chan *v1Datagram
}
type v1Datagram struct {
	body []byte
	addr *net.UDPAddr
}

func newV1Socket(socket *net.UDPConn) *v1Socket {
	const capacity = 128
	s := &v1Socket{socket: socket, done: make(chan struct{}), free: make(chan *v1Datagram, capacity), queue: make(chan *v1Datagram, capacity)}
	slots := make([]v1Datagram, capacity)
	for i := range slots {
		s.free <- &slots[i]
	}
	return s
}
func (s *v1Socket) offer(body []byte, addr *net.UDPAddr) {
	if len(body) == 0 || len(body) > directaes.MaxDatagram+256 || body[0]&0xc0 == 0x80 {
		return
	}
	select {
	case <-s.done:
		return
	case slot := <-s.free:
		slot.body = append(slot.body[:0], body...)
		slot.addr = addr
		s.queue <- slot
	default:
	}
}
func (s *v1Socket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-s.done:
			return 0, nil, net.ErrClosed
		case slot := <-s.queue:
			n, addr := len(slot.body), slot.addr
			if n <= len(b) {
				copy(b, slot.body)
			}
			slot.addr = nil
			s.free <- slot
			if n <= len(b) {
				return n, addr, nil
			}
		}
	}
}
func (s *v1Socket) WriteTo(b []byte, peer net.Addr) (int, error) {
	select {
	case <-s.done:
		return 0, net.ErrClosed
	default:
		return s.socket.WriteTo(b, peer)
	}
}
func (s *v1Socket) LocalAddr() net.Addr { return s.socket.LocalAddr() }
func (s *v1Socket) Close() error        { s.once.Do(func() { close(s.done) }); return nil }

// Pion tracks separate deadlines on the accepted connection.
func (s *v1Socket) SetDeadline(time.Time) error      { return net.ErrClosed }
func (s *v1Socket) SetReadDeadline(time.Time) error  { return net.ErrClosed }
func (s *v1Socket) SetWriteDeadline(time.Time) error { return net.ErrClosed }
