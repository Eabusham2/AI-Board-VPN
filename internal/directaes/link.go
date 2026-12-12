// Package directaes adds mutual authentication and AES-256-GCM to an existing
// stream or connected datagram socket. The 32-byte seed must be random and
// unique to the device. Socket creation and endpoint protection stay upstream.
package directaes

import (
	"context"
	"crypto/hkdf"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

var errNoKey = errors.New("direct AES requires a per-device key")

func derive(key [32]byte, purpose string, size int) ([]byte, error) {
	if key == [32]byte{} {
		return nil, errNoKey
	}
	return hkdf.Key(sha512.New384, key[:], nil, "router-vpn/direct-aes/v1/"+purpose, size)
}

// Client takes ownership of raw. The context covers only connection setup.
func Client(ctx context.Context, raw net.Conn, key [32]byte, datagram bool) (net.Conn, error) {
	return establish(ctx, raw, key, datagram, true)
}

// Server takes ownership of a raw stream or a connection from ListenUDP.Accept.
// The caller must authenticate before interpreting any service selector.
func Server(ctx context.Context, raw net.Conn, key [32]byte, datagram bool) (net.Conn, error) {
	return establish(ctx, raw, key, datagram, false)
}

type handshaker interface {
	net.Conn
	HandshakeContext(context.Context) error
}

func establish(ctx context.Context, raw net.Conn, key [32]byte, datagram, client bool) (net.Conn, error) {
	if raw == nil {
		return nil, errors.New("direct AES requires a connection")
	}
	var link handshaker
	err := ctx.Err()
	if err == nil {
		if datagram {
			link, err = newDatagram(raw, key, client)
		} else {
			link, err = newStream(raw, key, client)
		}
	}
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	err = link.HandshakeContext(ctx)
	if err == nil && datagram {
		err = link.(*packetLink).activate(ctx)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = link.Close()
		return nil, err
	}
	return link, nil
}

// Open binds a client to a fixed service. The authenticated selector precedes
// the stream once, or each outbound datagram. Replies contain only the payload.
func Open(ctx context.Context, raw net.Conn, key [32]byte, datagram bool, port uint16) (net.Conn, error) {
	if port == 0 {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, errors.New("direct AES requires a service port")
	}
	link, err := Client(ctx, raw, key, datagram)
	if err != nil {
		return nil, err
	}
	if datagram {
		link.(*packetLink).port = port
		return link, nil
	}

	// TLS Write has no context argument. Cancel only this initial write and
	// detach the callback before handing the authenticated stream to the caller.
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = raw.Close()
		close(closed)
	})
	var selector [2]byte
	binary.BigEndian.PutUint16(selector[:], port)
	n, err := link.Write(selector[:])
	if !stop() {
		<-closed
		return nil, ctx.Err()
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil && n != len(selector) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = link.Close()
		return nil, err
	}
	return link, nil
}
