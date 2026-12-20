package directaes

import (
	"encoding/base64"
	"errors"
	"io"
	"net"
	"sync"
)

// Preface distinguishes direct records on the shared, versioned start-layer
// listener. It never authenticates a connection or selects a destination.
const Preface = "RVPN-AES\x00\x01\r\n"

// PacketControlPreface routes authenticated v2 handshakes separately from v1.
const PacketControlPreface = "RVPN-AES\x00\x02\r\n"

// PacketPreface identifies client-to-board data, never an authenticated peer.
const PacketPreface = "RVPA\x00\x02"

// Seed accepts the single random credential issued by the paired board. Only
// protocol-specific HKDF outputs are used by the TLS and DTLS handshakes.
func Seed(value string) ([32]byte, error) {
	var seed [32]byte
	if len(value) != base64.StdEncoding.EncodedLen(len(seed)) {
		return seed, errors.New("direct AES requires one 256-bit paired key")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	defer clear(b)
	if err != nil || len(b) != len(seed) || base64.StdEncoding.EncodeToString(b) != value {
		return seed, errors.New("invalid direct AES credential")
	}
	copy(seed[:], b)
	if seed == [32]byte{} {
		return seed, errNoKey
	}
	return seed, nil
}

type taggedConn struct {
	net.Conn
	mu                sync.Mutex
	datagram, started bool
	scratch           []byte
}

// Prefix operates on the already protected connected socket. Only the
// client-to-board direction needs a discriminator. Server replies go straight
// back to the authenticated session.
func Prefix(c net.Conn, datagram bool) net.Conn {
	return &taggedConn{Conn: c, datagram: datagram}
}

func (c *taggedConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.datagram {
		if !c.started {
			n, err := io.WriteString(c.Conn, Preface)
			if err != nil {
				return 0, err
			}
			if n != len(Preface) {
				return 0, io.ErrShortWrite
			}
			c.started = true
		}
		return c.Conn.Write(b)
	}
	tag := PacketControlPreface
	if packetRecord(b) {
		tag = PacketPreface
	}
	if len(b) > 65507-len(tag) {
		return 0, io.ErrShortBuffer
	}
	c.scratch = append(c.scratch[:0], tag...)
	c.scratch = append(c.scratch, b...)
	return c.writeDatagram(c.scratch, len(b))
}

// Caller holds c.mu across the entire connected write.
func (c *taggedConn) writeDatagram(frame []byte, size int) (int, error) {
	n, err := c.Conn.Write(frame)
	if err != nil {
		return 0, err
	}
	if n != len(frame) {
		return 0, io.ErrShortWrite
	}
	return size, nil
}

// Keep the discriminator next to the client's reusable SRTP output. DTLS
// control writes still use separate scratch space and the same socket lock.
func packetSender(conn net.Conn) ([]byte, func([]byte) (int, error)) {
	const capacity = MaxDatagram + PacketOverhead
	c, ok := conn.(*taggedConn)
	if !ok || !c.datagram {
		return make([]byte, 0, capacity), conn.Write
	}
	frame := make([]byte, len(PacketPreface)+capacity)
	copy(frame, PacketPreface)
	wire := frame[len(PacketPreface):]
	return wire[:0], func(b []byte) (int, error) {
		// Fall back to the ordinary writer if the cipher moved its output.
		if !packetRecord(b) || &b[0] != &wire[0] {
			return c.Write(b)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.writeDatagram(frame[:len(PacketPreface)+len(b)], len(b))
	}
}
