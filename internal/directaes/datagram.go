package directaes

import (
	"context"
	"crypto"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/protocol"
	ext "github.com/pion/dtls/v4/pkg/protocol/extension/dtls13"
	"github.com/pion/dtls/v4/pkg/protocol/handshake"
)

// MaxDatagram is the DTLS plaintext limit, including the two-byte selector
// for datagrams sent by Open. The path MTU can impose a smaller limit.
const MaxDatagram = 1 << 14

const (
	receiveSize = MaxDatagram + 256 // include DTLS record headers and authentication tag
	identity    = "direct-aes-v1"
)

func externalPSK(key [32]byte) (dtls.PSK, error) {
	secret, err := derive(key, "dtls13/external-psk", crypto.SHA384.Size())
	return dtls.PSK{Identity: []byte(identity), Key: secret, Hash: crypto.SHA384}, err
}

// Pion also offers psk_ke by default. Limit the offer before Pion computes
// the binder and reject a server flight without an ephemeral key share.
func offerDHE(h handshake.MessageClientHello) handshake.Message {
	for _, e := range h.Extensions {
		if modes, ok := e.(*ext.PSKKeyExchangeModes); ok {
			modes.Modes = []ext.PSKKeyExchangeMode{ext.PSKDHEKE}
			return &h
		}
	}
	return nil
}

func requireDHE(h handshake.MessageServerHello) handshake.Message {
	if h.Random.MarshalFixed() == [32]byte(handshake.HelloRetryRequestRandom()) {
		return &h
	}
	for _, e := range h.Extensions {
		if _, ok := e.(*ext.ServerKeyShare); ok {
			return &h
		}
	}
	return nil // Pion rejects a nil hook result before transmitting the flight.
}

// ListenUDP takes ownership of pc. Accept returns a pending handshake that
// must be passed directly to Server. Close accepted connections separately.
func ListenUDP(pc net.PacketConn, key [32]byte) (net.Listener, error) {
	if pc == nil {
		return nil, errors.New("direct AES requires a packet socket")
	}
	psk, err := externalPSK(key)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	selectKey := func(ids [][]byte) (*dtls.PSK, error) {
		if len(ids) != 1 || string(ids[0]) != identity {
			return nil, errors.New("unknown direct AES identity")
		}
		return &psk, nil
	}
	l, err := dtls.Listen(pc,
		dtls.WithMinVersion(protocol.Version1_3), dtls.WithMaxVersion(protocol.Version1_3),
		dtls.WithCipherSuites(ciphersuite.TLS_AES_256_GCM_SHA384),
		dtls.WithPSK(nil, selectKey, dtls.WithPSKIdentityLimit(1)),
		dtls.WithServerHelloMessageHook(requireDHE),
		dtls.WithReceiveBufferSize(receiveSize),
	)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	return &packetListener{Listener: l, psk: &psk}, nil
}

type packetListener struct {
	net.Listener
	psk *dtls.PSK
}

type pending struct {
	*dtls.Conn
	listener *packetListener
}

func (l *packetListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &pending{Conn: c.(*dtls.Conn), listener: l}, nil
}

// A protected socket may hide its file descriptor or implement framing. Use
// only its connected methods, even if it also implements net.PacketConn.
type connected struct {
	net.Conn
	remote net.Addr
	close  func() error
}

func (c connected) Close() error { return c.close() }

func (c connected) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.remote, err
}

func (c connected) WriteTo(b []byte, _ net.Addr) (int, error) {
	n, err := c.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return n, err
}

func newDatagram(raw net.Conn, key [32]byte, client bool) (*packetLink, error) {
	psk, err := externalPSK(key)
	if err != nil {
		return nil, err
	}
	if !client {
		defer clear(psk.Key)
		c, ok := raw.(*pending)
		if !ok || subtle.ConstantTimeCompare(c.listener.psk.Key, psk.Key) != 1 {
			return nil, errors.New("direct AES requires an accepted connection from the matching listener")
		}
		return &packetLink{Conn: c.Conn}, nil
	}
	peer := raw.RemoteAddr()
	if peer == nil {
		return nil, errors.New("direct AES requires a connected datagram socket")
	}
	socket := connected{raw, peer, sync.OnceValue(raw.Close)}
	c, err := dtls.Client(socket, peer,
		dtls.WithMinVersion(protocol.Version1_3), dtls.WithMaxVersion(protocol.Version1_3),
		dtls.WithCipherSuites(ciphersuite.TLS_AES_256_GCM_SHA384),
		dtls.WithPSK(func() ([]dtls.PSK, error) { return []dtls.PSK{psk}, nil }, nil),
		dtls.WithClientHelloMessageHook(offerDHE),
		dtls.WithReceiveBufferSize(receiveSize),
	)
	if err != nil {
		return nil, err
	}
	return &packetLink{Conn: c, closeClient: socket.close}, nil
}

type packetLink struct {
	*dtls.Conn
	port        uint16
	closeClient func() error

	readMu sync.Mutex
	unread []byte

	writeMu sync.Mutex
	frame   []byte
	writes  uint32
}

func (c *packetLink) Close() error {
	// Pion sends close_notify with a background context. A stalled protected
	// socket must not hold up network retirement. Only clients own a socket.
	if c.closeClient != nil {
		timer := time.AfterFunc(250*time.Millisecond, func() { _ = c.closeClient() })
		defer timer.Stop()
	}
	return c.Conn.Close()
}

// A short caller buffer must not silently truncate or consume a packet.
func (c *packetLink) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.unread) == 0 {
		if len(b) >= MaxDatagram {
			return c.Conn.Read(b)
		}
		if c.unread == nil {
			c.unread = make([]byte, 0, MaxDatagram)
		}
		n, err := c.Conn.Read(c.unread[:MaxDatagram])
		if err != nil {
			return 0, err
		}
		c.unread = c.unread[:n]
	}
	if len(b) < len(c.unread) {
		return 0, io.ErrShortBuffer
	}
	n := copy(b, c.unread)
	c.unread = c.unread[:0]
	return n, nil
}

func (c *packetLink) Write(b []byte) (int, error) {
	if len(b) > MaxDatagram || (c.port != 0 && len(b) > MaxDatagram-2) {
		return 0, errors.New("direct AES datagram exceeds the DTLS record limit")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	// Pion reports advisory usage limits. Rotate before the 2^24.5 AES-GCM
	// ceiling, leaving headroom for control traffic and retransmissions.
	if c.writes >= 1<<24 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := c.UpdateKeys(ctx, dtls.KeyUpdateOptions{})
		cancel()
		if err != nil {
			_ = c.Close()
			return 0, err
		}
		c.writes = 0
	}
	c.writes++
	payload := b
	if c.port != 0 {
		c.frame = binary.BigEndian.AppendUint16(c.frame[:0], c.port)
		c.frame = append(c.frame, b...)
		payload = c.frame
	}
	n, err := c.Conn.Write(payload)
	if err != nil {
		return 0, err
	}
	if n != len(payload) {
		return 0, io.ErrShortWrite
	}
	return len(b), nil
}
