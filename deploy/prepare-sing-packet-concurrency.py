#!/usr/bin/env python3
"""Compose the pinned UDP fixes in one checksum-verified owned sing copy.

sing 0.9.4 stores a multiword remote address on every packet receive while the
reply goroutine reads it. Guard all three receive APIs and all reply/getter APIs
without holding a lock across network IO. The same copy also preserves complete
65535-byte UDP ciphertext in default and low-memory builds. Both native build
preparations use this owner, so neither can replace the other's dependency.
The SOCKS client association also couples its UDP socket to the lifetime of
its negotiated TCP control connection and synchronizes its own reply endpoint.
Its write APIs report payload bytes and reject incomplete SOCKS UDP frames.
Its ordinary read APIs reserve wire headroom outside the caller's payload.
HTTP CONNECT cancellation also joins its original handshake socket close before
returning, including cancellation racing a successful response.
Preserve TCP capacities, upstream routing semantics, the whole-module h1
checksum, and the license; never edit the Go module cache.
"""
from pathlib import Path, PurePosixPath
import base64
import hashlib
import json
import stat
import subprocess
import tempfile
import zipfile

CORE = '1ac1a339cb1223e9c70eae14c44411c75033c02d'
MODULE = 'github.com/sagernet/sing'
VERSION = 'v0.9.4'
SUM = 'h1:nIdH+Yvy4NzTezB+c3z/9of1jLRggnrtMtb3uMOIaNM='
COPY = 'routervpn-patched-sing'
PREFIX = MODULE + '@' + VERSION + '/'
MAX_BYTES = 32 * 1024 * 1024
BUFFER_FILES = {
    'common/buf/buffer_standard.go': ('608fbf3f13067a7568c491990dba764b81107e87', '16 * 1024'),
    'common/buf/buffer_low_memory.go': ('81fb10a26460dea3586486118d091a43020284eb', '8 * 1024'),
}
PATCHES = {
    'common/bufio/bind.go': ('dd46fb836525f573a1d4578ad73903dc766516c6', (
        ('\t"net"\n', '\t"net"\n\t"sync"\n'),
        ('\tremoteAddr M.Socksaddr\n', '\tremoteMu   sync.RWMutex\n\tremoteAddr M.Socksaddr\n'),
        ('func (c *serverPacketConn) Read(p []byte)',
         '// Packet receives and replies run concurrently for one SOCKS association.\n'
         '// Copy the complete endpoint under its own lock, never across socket IO.\n'
         'func (c *serverPacketConn) setRemoteAddr(addr M.Socksaddr) {\n'
         '\tc.remoteMu.Lock()\n\tc.remoteAddr = addr\n\tc.remoteMu.Unlock()\n}\n\n'
         'func (c *serverPacketConn) remoteAddress() M.Socksaddr {\n'
         '\tc.remoteMu.RLock()\n\taddr := c.remoteAddr\n\tc.remoteMu.RUnlock()\n\treturn addr\n}\n\n'
         'func (c *serverPacketConn) Read(p []byte)'),
        ('\tc.remoteAddr = M.SocksaddrFromNet(addr)\n', '\tc.setRemoteAddr(M.SocksaddrFromNet(addr))\n'),
        ('\tc.remoteAddr = destination\n', '\tc.setRemoteAddr(destination)\n'),
        ('return c.NetPacketConn.WriteTo(p, c.remoteAddr.UDPAddr())', 'return c.NetPacketConn.WriteTo(p, c.remoteAddress().UDPAddr())'),
        ('return c.NetPacketConn.WritePacket(buffer, c.remoteAddr)', 'return c.NetPacketConn.WritePacket(buffer, c.remoteAddress())'),
        ('\treturn c.remoteAddr\n', '\treturn c.remoteAddress()\n'),
    )),
    'common/bufio/bind_wait.go': ('779474cade3a2e9419ace0ea23eb255ebd555745', (
        ('\tw.remoteAddr = destination\n', '\tw.setRemoteAddr(destination)\n'),
    )),
}
PATCHES.update({name: (digest, (('UDPBufferSize = ' + size, 'UDPBufferSize = 65535'),))
                for name, (digest, size) in BUFFER_FILES.items()})

ASSOCIATION_FILES = {
    'protocol/socks/packet.go': ('583600cacce0cbdf96a63d27c2a95874c3341f55', (
        ('\t"bytes"\n\t"net"\n', '\t"bytes"\n\t"errors"\n\t"net"\n\t"sync"\n'),
        ('\tremoteAddr M.Socksaddr\n\tunderlying net.Conn\n',
         '\tremoteMu   sync.RWMutex\n\tremoteAddr M.Socksaddr\n\tunderlying net.Conn\n\tcontrol    *clientAssociationControl\n'),
        ('func (c *AssociatePacketConn) ReadFrom(', '''// Only a completed client UDP ASSOCIATE owns this control observer. Server
// and lazy-response constructors keep their existing handshake ownership.
// RFC 1928 ends the association when its TCP control connection terminates.
type clientAssociationControl struct {
	udp, tcp net.Conn
	once     sync.Once
	joined   chan struct{}
	err      error
}

func (c *clientAssociationControl) retire() {
	c.once.Do(func() {
		for _, conn := range []net.Conn{c.udp, c.tcp} {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				c.err = errors.Join(c.err, err)
			}
		}
	})
}

func (c *clientAssociationControl) Close() error {
	c.retire()
	<-c.joined
	return c.err
}

func newClientAssociatePacketConn(conn net.Conn, remoteAddr M.Socksaddr, underlying net.Conn) *AssociatePacketConn {
	association := NewAssociatePacketConn(conn, remoteAddr, underlying)
	control := &clientAssociationControl{udp: conn, tcp: underlying, joined: make(chan struct{})}
	association.control = control
	go func() {
		defer close(control.joined)
		var unexpected [1]byte
		_, _ = underlying.Read(unexpected[:])
		control.retire()
	}()
	return association
}

// Copy the complete endpoint without holding its lock across packet I/O.
func (c *AssociatePacketConn) setRemoteAddress(address M.Socksaddr) {
	c.remoteMu.Lock()
	c.remoteAddr = address
	c.remoteMu.Unlock()
}

func (c *AssociatePacketConn) remoteAddress() M.Socksaddr {
	c.remoteMu.RLock()
	address := c.remoteAddr
	c.remoteMu.RUnlock()
	return address
}

func (c *AssociatePacketConn) ReadFrom('''),
        ('\tc.remoteAddr = destination\n\taddr = destination.UDPAddr()',
         '\tc.setRemoteAddress(destination)\n\taddr = destination.UDPAddr()'),
        ('\tc.remoteAddr = destination\n\treturn destination, nil',
         '\tc.setRemoteAddress(destination)\n\treturn destination, nil'),
        ('return c.WriteTo(b, c.remoteAddr)', 'return c.WriteTo(b, c.remoteAddress())'),
        ('return c.remoteAddr.UDPAddr()', 'return c.remoteAddress().UDPAddr()'),
        ('func (c *AssociatePacketConn) Close() error {\n\treturn common.Close(',
         'func (c *AssociatePacketConn) Close() error {\n\tif c.control != nil {\n\t\treturn c.control.Close()\n\t}\n\treturn common.Close('),
    )),
    'protocol/socks/packet_wait.go': ('ecf673acc8ffb99be71f271122d8bdddd6460a5b', (
        ('\tw.conn.remoteAddr = destination\n', '\tw.conn.setRemoteAddress(destination)\n'),
    )),
    'protocol/socks/client.go': ('ccfb6ae89e38771c96d2d3b7d065d26e3d70a545', (
        ('return NewAssociatePacketConn(udpConn, address, tcpConn), nil',
         'return newClientAssociatePacketConn(udpConn, address, tcpConn), nil'),
    )),
}
PATCHES.update(ASSOCIATION_FILES)

# The client offers exactly one method. A peer cannot select another method
# and silently discard captured credentials or request credentials not offered.
# This is separate from the already published packet/control-lifetime group.
AUTH_FILES = {
    'protocol/socks/handshake.go': ('c6970ea3e56ec8bf49fda1c97fa1f86a4f8dbf23', (
        ('\tif authResponse.Method == socks5.AuthTypeUsernamePassword {\n',
         '\tif authResponse.Method != method {\n'
         '\t\treturn socks5.Response{}, E.New("socks5: server selected an unoffered authentication method")\n'
         '\t}\n'
         '\tif authResponse.Method == socks5.AuthTypeUsernamePassword {\n'),
    )),
}
PATCHES.update(AUTH_FILES)

# Keep the earlier association transform independently identifiable: an owned
# copy may already have authentication and control lifetime fixes, but still
# report the framing bytes as application bytes. Only that complete previous
# version may be upgraded, after the original whole-module checksum is proved.
PAYLOAD_FILES = {
    'protocol/socks/packet.go': (ASSOCIATION_FILES['protocol/socks/packet.go'][0],
        ASSOCIATION_FILES['protocol/socks/packet.go'][1] + (
        ('\t"errors"\n\t"net"\n', '\t"errors"\n\t"io"\n\t"net"\n'),
        ('\treturn c.conn.Write(buffer.Bytes())\n',
         '\treturn c.writePayload(buffer.Bytes(), len(p))\n'),
        ('func (c *AssociatePacketConn) ReadPacket(', '''// One SOCKS datagram must remain one underlying write. Report application
// bytes only, preserve socket errors, and reject incomplete or invalid frame
// counts even when an underlying writer incorrectly reports no error.
func (c *AssociatePacketConn) writePayload(frame []byte, payloadSize int) (int, error) {
	n, err := c.conn.Write(frame)
	if n < 0 || n > len(frame) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return 0, err
	}
	if n != len(frame) && err == nil {
		err = io.ErrShortWrite
	}
	n -= len(frame) - payloadSize
	if n < 0 {
		n = 0
	}
	return n, err
}

func (c *AssociatePacketConn) ReadPacket('''),
        ('func (c *AssociatePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {\n',
         'func (c *AssociatePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {\n'
         '\tdefer buffer.Release()\n\tpayloadSize := buffer.Len()\n'),
        ('\treturn c.conn.WriteBuffer(buffer)\n',
         '\t_, err = c.writePayload(buffer.Bytes(), payloadSize)\n\treturn err\n'),
    )),
}
PATCHES.update(PAYLOAD_FILES)

# net.Conn/PacketConn callers supply payload capacity, not SOCKS framing
# headroom. Receive one bounded datagram independently of that capacity so a
# valid exact-size read does not discard a header-sized tail of its payload.
READ_FILES = {
    'protocol/socks/packet.go': (PAYLOAD_FILES['protocol/socks/packet.go'][0],
        PAYLOAD_FILES['protocol/socks/packet.go'][1] + (
        ('func (c *AssociatePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {\n'
         '\tn, err = c.conn.Read(p)\n\tif err != nil {\n\t\treturn\n\t}\n'
         '\tif n < 3 {\n\t\treturn 0, nil, ErrInvalidPacket\n\t}\n'
         '\treader := bytes.NewReader(p[3:n])\n'
         '\tdestination, err := M.SocksaddrSerializer.ReadAddrPort(reader)\n'
         '\tif err != nil {\n\t\treturn\n\t}\n'
         '\tc.setRemoteAddress(destination)\n\taddr = destination.UDPAddr()\n'
         '\tindex := 3 + int(reader.Size()) - reader.Len()\n'
         '\tn = copy(p, p[index:n])\n\treturn\n}',
         '''func (c *AssociatePacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	// The caller owns payload capacity only. One private bounded frame keeps
	// SOCKS headers from consuming that capacity; any excess payload belongs
	// to this datagram and is discarded, never borrowed from the next one.
	buffer := buf.NewPacket()
	defer buffer.Release()
	frame := buffer.FreeBytes()
	n, err = c.conn.Read(frame)
	if err != nil {
		return 0, nil, err
	}
	if n < 3 || n > len(frame) {
		return 0, nil, ErrInvalidPacket
	}
	reader := bytes.NewReader(frame[3:n])
	destination, err := M.SocksaddrSerializer.ReadAddrPort(reader)
	if err != nil {
		return 0, nil, err
	}
	c.setRemoteAddress(destination)
	addr = destination.UDPAddr()
	index := 3 + int(reader.Size()) - reader.Len()
	n = copy(p, frame[index:n])
	return
}'''),
    )),
}
PATCHES.update(READ_FILES)

# A rejected/closed UDP association can be replaced under the same cache key
# before its original handler completes. Publish the immutable reply writer
# inside the existing cache constructor, and retire only that original value.
# Pinned sing-shadowsocks v0.2.8 has six init callbacks: writer allocation,
# optionally auth.ContextWithUser (context.WithValue), only. Sing delegates
# likewise only wrap/allocate writers. These audited constructors do not block,
# perform I/O, or reenter this cache; packet handlers still run outside its lock.
UDPNAT_FILES = {
    'common/udpnat/service.go': ('5b491b5120aa008091e2d66e1505288d7be68d93', (
        ('\tc, loaded := s.nat.LoadOrStore(key, func() *conn {\n',
         '\tvar initializedContext context.Context\n\tc, loaded := s.nat.LoadOrStore(key, func() *conn {\n'),
        ('\t\tc.ctx, c.cancel = context.WithCancelCause(ctx)\n\t\treturn c\n',
         '\t\tc.ctx, c.cancel = context.WithCancelCause(ctx)\n'
         '\t\tinitializedContext, c.source = init(c)\n\t\treturn c\n'),
        ('\t\tctx, c.source = init(c)\n', '\t\tctx = initializedContext\n'),
        ('\n\t\t\t\t\ts.nat.Delete(key)\n', '\n\t\t\t\t\ts.nat.DeleteIf(key, func(current *conn) bool { return current == c })\n'),
        ('\n\t\t\t\ts.nat.Delete(key)\n', '\n\t\t\t\ts.nat.DeleteIf(key, func(current *conn) bool { return current == c })\n'),
        ('\n\t\ts.nat.Delete(key)\n', '\n\t\ts.nat.DeleteIf(key, func(current *conn) bool { return current == c })\n'),
    )),
    'common/cache/lrucache.go': ('664d3a78ca27148f677ec6f8e570a5e332a2b919', (
        ('// Delete removes the value associated with a key.\n',
         '// DeleteIf retires a captured value only while it still owns this key.\n'
         '// The predicate must not call back into the cache or perform I/O.\n'
         'func (c *LruCache[K, V]) DeleteIf(key K, matches func(V) bool) {\n'
         '\tc.mu.Lock()\n\tdefer c.mu.Unlock()\n'
         '\tif le, ok := c.cache[key]; ok && matches(le.Value.value) {\n'
         '\t\tc.deleteElement(le)\n\t}\n}\n\n'
         '// Delete removes the value associated with a key.\n'),
    )),
}
PATCHES.update(UDPNAT_FILES)


# A completed CONNECT response can race context cancellation. The callback
# retains its original handshake socket until its Close has completed; a nil
# result must not release the caller while that owned teardown is still active.
CONNECT_FILES = {
    'protocol/http/client.go': ('287e64743d4d7deafea38ac526c39623e0c2a1a2', (
        ('\t\thandshakeConn := conn\n\t\tstopContext := context.AfterFunc(ctx, func() {\n\t\t\t_ = handshakeConn.Close()\n\t\t})', '\t\thandshakeConn := conn\n\t\tcontextClosed := make(chan struct{})\n\t\tstopContext := context.AfterFunc(ctx, func() {\n\t\t\tdefer close(contextClosed)\n\t\t\t_ = handshakeConn.Close()\n\t\t})'),
        ('\t\t\tif !stopContext() {\n\t\t\t\tresult = nil', '\t\t\tif !stopContext() {\n\t\t\t\t// Cancellation keeps the original handshake socket until Close joins.\n\t\t\t\t<-contextClosed\n\t\t\t\tresult = nil'),
    )),
}
PATCHES.update(CONNECT_FILES)


# Connected UoT uses a single framed write on the pinned buffered fallback.
# Keep first-request, unconnected, and genuine vector writes on the original path.
PREVIOUS_UOT_FILES = {
    'common/uot/conn.go': ('c04a5d74e07147e4ee1d1f492e948353c3179066', (
        ('''func (c *Conn) Read(p []byte) (n int, err error) {
	n, _, err = c.ReadFrom(p)''',
         '''func (c *Conn) Read(p []byte) (n int, err error) {
	// A connected stream has no per-frame destination to decode. Avoid
	// allocating a UDPAddr that net.Conn.Read immediately discards.
	if c.isConnect {
		return c.readPayload(p)
	}
	n, _, err = c.ReadFrom(p)'''),
        ('''	var length uint16
	err = binary.Read(c.Conn, binary.BigEndian, &length)
	if err != nil {
		return
	}
	if len(p) < int(length) {
		err = E.Cause(io.ErrShortBuffer, "UoT read")
		return
	}
	n, err = io.ReadFull(c.Conn, p[:length])
	if err == nil {
		addr = destination.UDPAddr()
	}
	return
}''',
         '''	n, err = c.readPayload(p)
	if err == nil {
		addr = destination.UDPAddr()
	}
	return
}

func (c *Conn) readPayload(p []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if len(p) < length {
		return 0, E.Cause(io.ErrShortBuffer, "UoT read")
	}
	return io.ReadFull(c.Conn, p[:length])
}

// Only fold the exact lazy client's buffered fallback after its first
// request. Preserve real vector writers, address framing and all wrappers.
func (c *Conn) bufferedConnect() bool {
	lazy, ok := c.Conn.(*LazyClientConn)
	if !ok || !c.isConnect || c.writer != lazy || !lazy.requestWritten.Load() {
		return false
	}
	_, buffered := lazy.writer.(*bufio.BufferedVectorisedWriter)
	return buffered
}

// The existing write lock covers one complete frame. Use the same stream
// Write as BufferedVectorisedWriter, including its authenticated owner.
func (c *Conn) writeConnectedFrame(frame []byte) error {
	binary.BigEndian.PutUint16(frame, uint16(len(frame)-2))
	n, err := c.Conn.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}'''),
        ('''	destination := M.SocksaddrFromNet(addr)
	var bufferLen int''',
         '''	// The UoT length is a uint16. Reject before emitting any frame.
	if len(p) > 65535 {
		return 0, io.ErrShortBuffer
	}
	if c.bufferedConnect() {
		frame := buf.NewSize(2 + len(p))
		defer frame.Release()
		data := frame.Extend(2 + len(p))
		copy(data[2:], p)
		if err := c.writeConnectedFrame(data); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	destination := M.SocksaddrFromNet(addr)
	var bufferLen int'''),
        ('''	var headerLen int
	if !c.isConnect {''',
         '''	if buffer.Len() > 65535 {
		buffer.Release()
		return io.ErrShortBuffer
	}
	if buffer.Start() >= 2 && c.bufferedConnect() {
		// WritePacket transfers ownership. Reuse the supplied headroom
		// instead of copying the payload into a second plaintext buffer.
		defer buffer.Release()
		buffer.ExtendHeader(2)
		return c.writeConnectedFrame(buffer.Bytes())
	}
	var headerLen int
	if !c.isConnect {'''),
    )),
}

# Native MAX, ALL and CUSTOM can use the same fixed SS stream. Keep
# address-bearing packets and the first request on the negotiated path.
_uot_blob, _uot_edits = PREVIOUS_UOT_FILES['common/uot/conn.go']
UOT_FILES = {
    'common/uot/conn.go': (_uot_blob, _uot_edits + (
        ('\t"net"\n', '\t"net"\n\t"net/netip"\n'),
        ('// The existing write lock covers one complete frame.',
         '''// Retain both locks. The lazy UoT request must be complete and the
// authenticated owner itself must accept an owned buffer. Never unwrap a
// transport, infer a route from a mode name or expose the cipher.
type guardedFrameWriter interface {
	N.ExtendedWriter
	N.FrontHeadroom
	N.RearHeadroom
	WriteAuthenticatedStream(func(net.Conn) error) error
}

func (c *Conn) fixedWriter() guardedFrameWriter {
	if !c.bufferedConnect() || c.destination.Fqdn != "" || c.destination.Port == 0 || c.destination.Port == 53 {
		return nil
	}
	ip := c.destination.Addr
	if !ip.Is4() || (!ip.IsPrivate() && ip != netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
		return nil
	}
	w, _ := c.Conn.(*LazyClientConn).Conn.(guardedFrameWriter)
	return w
}

// Reserve cipher space once. WriteBuffer consumes the frame, including
// on errors. Never reuse the caller's borrowed plaintext for encryption.
func (c *Conn) writeOwnedFrame(p []byte, owned *buf.Buffer) (bool, error) {
	n := len(p)
	if n == 0 || n > 65533 {
		return false, nil
	}
	w := c.fixedWriter()
	if w == nil {
		return false, nil
	}
	front, rear := w.FrontHeadroom(), w.RearHeadroom()
	if front < 0 || rear < 0 || front > 65535 || rear > 65535 || front+2+n+rear > 65535 {
		return false, nil
	}
	if owned == nil || owned.Start() < front+2 || owned.FreeLen() < rear {
		frame := buf.NewSize(front + 2 + n + rear)
		frame.Resize(front+2, 0)
		copy(frame.Extend(n), p)
		if owned != nil {
			owned.Release()
		}
		owned = frame
	}
	binary.BigEndian.PutUint16(owned.ExtendHeader(2), uint16(n))
	return true, w.WriteBuffer(owned)
}

// The existing write lock covers one complete frame.'''),
        ('''		common.Must1(buffer.Write(p))
		return c.Conn.Write(buffer.Bytes())''',
         '''		common.Must1(buffer.Write(p))
		if c.isConnect {
			// Report only the payload length to the caller.
			// A short frame cannot be retried on the same stream.
			if err := c.writeConnectedFrame(buffer.Bytes()); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		return c.Conn.Write(buffer.Bytes())'''),
        ('''	if c.bufferedConnect() {
		frame := buf.NewSize(2 + len(p))''',
         '''	if handled, writeErr := c.writeOwnedFrame(p, nil); handled {
		if writeErr != nil {
			return 0, writeErr
		}
		return len(p), nil
	}
	if c.bufferedConnect() {
		frame := buf.NewSize(2 + len(p))'''),
        ('''	if buffer.Start() >= 2 && c.bufferedConnect() {''',
         '''	if handled, err := c.writeOwnedFrame(buffer.Bytes(), buffer); handled {
		return err
	}
	if buffer.Start() >= 2 && c.bufferedConnect() {'''),
    )),
    'common/uot/conn_wait.go': ('7341c882add226f0ccfb011d3c092b16223c5c5d', (
        ('''	buffer = c.readWaitOptions.NewPacketBuffer()''',
         '''	// The authenticated length is known. Limit this allocation only,
	// retaining the configured MTU and downstream prefix/trailer space.
	options := c.readWaitOptions
	if length > 0 && options.MTU == 0 && c.fixedWriter() != nil &&
		options.FrontHeadroom >= 0 && options.RearHeadroom >= 0 && options.ReadOverhead >= 0 &&
		options.FrontHeadroom <= buf.UDPBufferSize && options.RearHeadroom <= buf.UDPBufferSize &&
		options.ReadOverhead <= buf.UDPBufferSize &&
		int(length)+options.FrontHeadroom+options.RearHeadroom+options.ReadOverhead <= buf.UDPBufferSize {
		options.MTU = int(length)
	}
	buffer = options.NewPacketBuffer()'''),
    )),
}
# Also validate a prepared copy containing the scalar-only guard.
SCALAR_UOT_FILES = UOT_FILES
_uot_blob, _uot_edits = SCALAR_UOT_FILES['common/uot/conn.go']
UOT_FILES = dict(SCALAR_UOT_FILES)
UOT_FILES['common/uot/conn.go'] = (_uot_blob, _uot_edits + (
    ('''func (c *Conn) fixedWriter() guardedFrameWriter {
	if !c.bufferedConnect() || c.destination.Fqdn != "" || c.destination.Port == 0 || c.destination.Port == 53 {
		return nil
	}
	ip := c.destination.Addr
	if !ip.Is4() || (!ip.IsPrivate() && ip != netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
		return nil
	}
	w, _ := c.Conn.(*LazyClientConn).Conn.(guardedFrameWriter)
	return w
}''',
     '''func (c *Conn) fixedOwner() guardedFrameWriter {
	lazy, ok := c.Conn.(*LazyClientConn)
	if !ok || !c.isConnect || c.writer != lazy || !lazy.request.IsConnect ||
		lazy.request.Destination != c.destination || c.destination.Fqdn != "" ||
		c.destination.Port == 0 || c.destination.Port == 53 {
		return nil
	}
	ip := c.destination.Addr
	if !ip.Is4() || (!ip.IsPrivate() && ip != netip.AddrFrom4([4]byte{127, 0, 0, 1})) {
		return nil
	}
	if _, ok = lazy.writer.(*bufio.BufferedVectorisedWriter); !ok {
		return nil
	}
	w, _ := lazy.Conn.(guardedFrameWriter)
	return w
}

func (c *Conn) fixedWriter() guardedFrameWriter {
	if w := c.fixedOwner(); w != nil && c.Conn.(*LazyClientConn).requestWritten.Load() {
		return w
	}
	return nil
}

// CalculateFrontHeadroom already walks the guard for the cipher prefix.
// Reserve the two additional bytes the tunnel packet writer needs.
func (c *Conn) FrontHeadroom() int {
	if c.fixedOwner() != nil {
		return 2
	}
	return 0
}

type connectedFrames struct {
	conn *Conn
}

// Expose batching only on the fixed authenticated path. The caller supplies
// an already available set. No extra read, timer, queue or socket is added.
func (c *Conn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	if c.fixedOwner() == nil {
		return nil, false
	}
	return connectedFrames{c}, true
}

func (b connectedFrames) WritePacketBatch(packets []*buf.Buffer, peers []M.Socksaddr) error {
	defer buf.ReleaseMulti(packets)
	if len(packets) == 0 || len(packets) != len(peers) {
		return io.ErrShortBuffer
	}
	for _, packet := range packets {
		if packet == nil || packet.Len() > 65535 {
			return io.ErrShortBuffer
		}
	}
	c := b.conn
	for start := 0; start < len(packets); {
		end, size := start, 0
		w := c.fixedWriter()
		if w != nil {
			for end < len(packets) && end-start < 8 && peers[end] == c.destination {
				cost := packets[end].Len() + 2
				if cost > 16384-34-size {
					break
				}
				size += cost
				end++
			}
		}
		if end-start < 2 {
			// The original authenticated request is always a standalone write.
			if _, err := c.Write(packets[start].Bytes()); err != nil {
				return err
			}
			start++
			continue
		}
		front, rear := w.FrontHeadroom(), w.RearHeadroom()
		if front < 0 || rear < 0 || front > 4096 || rear > 4096 {
			return io.ErrShortBuffer
		}
		frame := buf.NewSize(front + size + rear)
		frame.Resize(front, 0)
		for _, p := range packets[start:end] {
			binary.BigEndian.PutUint16(frame.Extend(2), uint16(p.Len()))
			copy(frame.Extend(p.Len()), p.Bytes())
		}
		c.writeAccess.Lock()
		err := w.WriteBuffer(frame)
		c.writeAccess.Unlock()
		if err != nil {
			return err
		}
		start = end
	}
	return nil
}'''),
))
# Upgrade only our exact earlier send-side batching projection. The receive
# operation keeps a complete connected frame under its authenticated owner.
SEND_UOT_FILES = UOT_FILES
_uot_blob, _uot_edits = SEND_UOT_FILES['common/uot/conn.go']
UOT_FILES = dict(SEND_UOT_FILES)
UOT_FILES['common/uot/conn.go'] = (_uot_blob, _uot_edits + (
    ('''func (c *Conn) readPayload(p []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if len(p) < length {
		return 0, E.Cause(io.ErrShortBuffer, "UoT read")
	}
	return io.ReadFull(c.Conn, p[:length])
}''',
     '''func (c *Conn) readPayload(p []byte) (n int, err error) {
	// Do not let another reader take the payload between its length
	// and data. The connected owner already serializes cipher reads.
	// Hold its lock once, even across partial records. Never retry a
	// partially consumed frame or ask the stream for the next packet.
	if owner, ok := c.fixedOwner().(interface {
		ReadAuthenticatedStream(func(net.Conn) error) error
	}); ok {
		err = owner.ReadAuthenticatedStream(func(in net.Conn) error {
			var readErr error
			n, readErr = readConnectedFrame(in, p)
			return readErr
		})
		return n, err
	}
	return readConnectedFrame(c.Conn, p)
}

func readConnectedFrame(in net.Conn, p []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		return 0, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if len(p) < length {
		return 0, E.Cause(io.ErrShortBuffer, "UoT read")
	}
	return io.ReadFull(in, p[:length])
}'''),
))
# The same authenticated UoT owner may hand a WG or AWG receiver all
# complete frames already decoded in one record. Never wait for an extra
# packet. Leave generic, variable-destination and DNS readers untouched.
CONNECTED_UOT_FILES = UOT_FILES
_uot_blob, _uot_edits = CONNECTED_UOT_FILES['common/uot/conn.go']
UOT_FILES = dict(CONNECTED_UOT_FILES)
UOT_FILES['common/uot/conn.go'] = (_uot_blob, _uot_edits + (
    ('import (\n', 'import (\n\t"context"\n'),
    ('func readConnectedFrame(in net.Conn, p []byte)', 'func readConnectedFrame(in io.Reader, p []byte)'),
    ('type Conn struct {\n', '''type Conn struct {
	recordMu sync.Mutex
	records *connectedRecordReader
	retired bool
'''),
    ('''func (c *Conn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
''', '''// RouterVPNConnectedReader transfers the exclusive read side of this
// freshly dialed association to a single bind generation. Each hold in
// pending is the authenticated reader's original buffer, never a new
// receive queue. A generation retains at most one record.
func (c *Conn) RouterVPNConnectedReader(ctx context.Context, peer netip.AddrPort) func([][]byte, []int) (int, error) {
	if ctx == nil || ctx.Done() == nil || ctx.Err() != nil || c.destination.AddrPort() != peer {
		return nil
	}
	c.recordMu.Lock()
	defer c.recordMu.Unlock()
	if c.retired || c.records != nil {return nil}
	owner, ok := c.fixedOwner().(interface{ CreateReadWaiter() (N.ReadWaiter, bool) })
	if !ok {
		return nil
	}
	waiter, ok := owner.CreateReadWaiter()
	if !ok || waiter == nil || waiter.InitializeReadWaiter(N.ReadWaitOptions{}) {
		return nil
	}
	r := &connectedRecordReader{waiter:waiter, ctx:ctx}
	c.records = r
	return r.read
}

// Close the original stream first so a pending authenticated read wakes,
// then join and release the final record before returning to the bind.
func (c *Conn) Close() error {
	c.recordMu.Lock()
	c.retired = true
	r := c.records
	c.recordMu.Unlock()
	err := c.Conn.Close()
	if r != nil {r.stop()}
	return err
}

type connectedRecordReader struct {
	mu sync.Mutex
	waiter N.ReadWaiter
	ctx context.Context
	pending *buf.Buffer
	terminal error
}

func (r *connectedRecordReader) discard() {
	if r.pending != nil {
		clear(r.pending.Bytes())
		r.pending.Release()
		r.pending = nil
	}
}

func (r *connectedRecordReader) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.discard()
	r.terminal = net.ErrClosed
}

// Read is called under mu only by readConnectedFrame for the first packet.
// A length or payload split across records remains one logical datagram.
func (r *connectedRecordReader) Read(dst []byte) (int, error) {
	for r.pending == nil || r.pending.IsEmpty() {
		r.discard()
		if r.ctx.Err() != nil {return 0, net.ErrClosed}
		var err error
		r.pending, err = r.waiter.WaitReadBuffer()
		if err != nil {return 0, err}
		if r.pending == nil {return 0, io.ErrNoProgress}
	}
	n := copy(dst, r.pending.Bytes())
	r.pending.Advance(n)
	return n, nil
}

func (r *connectedRecordReader) read(packets [][]byte, sizes []int) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ctx.Err() != nil {return 0, net.ErrClosed}
	if r.terminal != nil {return 0, r.terminal}
	if len(packets) == 0 || len(packets)>8 || len(sizes)<len(packets) {return 0, io.ErrShortBuffer}
	n,err:=readConnectedFrame(r,packets[0])
	if err!=nil {
		r.discard()
		r.terminal = err
		return 0, err
	}
	sizes[0]=n
	count:=1
	for count<len(packets) && r.pending!=nil && r.pending.Len()>=2 {
		payload:=r.pending.Bytes()
		n:=int(binary.BigEndian.Uint16(payload[:2]))
		if n+2>len(payload) || n>len(packets[count]) {break}
		sizes[count]=copy(packets[count],payload[2:2+n])
		r.pending.Advance(n+2)
		count++
	}
	if r.pending!=nil && r.pending.IsEmpty(){r.discard()}
	if r.ctx.Err()!=nil {r.discard();return 0, net.ErrClosed}
	return count, nil
}

func (c *Conn) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
'''),
))
PATCHES.update(UOT_FILES)

# Keep an existing native vector on the TCP leg only. Plain streams,
# packet flows and sessions with an outstanding handshake stay upstream.
_STREAM_UNWRAP = ('\trefreshUnwrap := func() {\n'
                  '\t\tsourceReader, readCounters = N.UnwrapCountReader(sourceReader, readCounters)')
STREAM_COPY_FILES = {
    'common/bufio/copy.go': ('fe34fdbb705bea5d4d10a5902b5eb2b67bcdff7c', (
        (_STREAM_UNWRAP, '''	// A native, authenticated record has already passed through the
	// transport. Preserve its original scatter list when the remaining
	// destination is a plain TCP socket. Never bypass a writer wrapper,
	// cached prefix, pending handshake or transfer counters.
	if tcp, ok := destinationWriter.(*net.TCPConn); ok && !session.options.Handshake.Upgradable() {
		if ready, ok := sourceReader.(interface {
			RouterVPNWriteReadyTCP(func(net.Buffers) (int64, error)) (int64, bool, error)
		}); ok {
			deliver := func(parts net.Buffers) (int64, error) {
				var written int64
				var writeErr error
				if len(parts) == 1 {
					count, e := tcp.Write(parts[0])
					written, writeErr = int64(count), e
				} else {
					written, writeErr = parts.WriteTo(tcp)
				}
				if writeErr != nil && n == 0 {
					writeErr = N.ReportHandshakeFailure(originSource, writeErr)
				}
				return written, writeErr
			}
			for {
				count, handled, readErr := ready.RouterVPNWriteReadyTCP(deliver)
				if !handled {
					break
				}
				if count > 0 {
					n += count
					if err = session.Transfer(count); err != nil {
						return n, err
					}
				}
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						return n, nil
					}
					return n, readErr
				}
				if count == 0 {
					return n, io.ErrNoProgress
				}
			}
		}
	}
''' + _STREAM_UNWRAP),
    )),
}
PATCHES.update(STREAM_COPY_FILES)



def git_blob(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def _transform(relative, data, patches, reverse=False):
    if relative not in patches:
        return data
    blob, edits = patches[relative]
    if not reverse and git_blob(data) != blob:
        raise ValueError('Pinned sing packet boundary changed: ' + relative)
    for old, new in reversed(edits) if reverse else edits:
        source, target = (new, old) if reverse else (old, new)
        source, target = source.encode(), target.encode()
        if data.count(source) != 1:
            raise ValueError('Unexpected sing packet patch boundary: ' + relative)
        data = data.replace(source, target, 1)
    if reverse and git_blob(data) != blob:
        raise ValueError('Prepared sing packet source has unrelated changes: ' + relative)
    return data


def transform(relative, data, reverse=False):
    return _transform(relative, data, PATCHES, reverse)


def without_payload_write_fix(relative, data):
    """Exact previous owned source for the native negative control only."""
    if relative not in PAYLOAD_FILES:
        raise ValueError('No pinned SOCKS payload transform for: ' + relative)
    return _transform(relative, transform(relative, data, reverse=True), ASSOCIATION_FILES)


def without_payload_read_fix(relative, data):
    """Exact published write/auth/control source for the read regression."""
    if relative not in READ_FILES:
        raise ValueError('No pinned SOCKS payload read transform for: ' + relative)
    return _transform(relative, transform(relative, data, reverse=True), PAYLOAD_FILES)


def h1(rows):
    summary = ''.join(digest + '  ' + name + '\n' for name, digest in sorted(rows))
    return 'h1:' + base64.b64encode(hashlib.sha256(summary.encode()).digest()).decode()


def verify_tree(directory, allow_packet_only=False):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError('Prepared sing must be an owned directory')
    rows, total, upgrades, pristine_upgrades = [], 0, {}, set()
    uot_versions = {}
    for path in sorted(directory.rglob('*')):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError('Prepared sing contains a linked or special entry')
        if path.is_dir():
            continue
        relative = path.relative_to(directory).as_posix()
        if '\n' in relative or '\r' in relative:
            raise ValueError('Invalid prepared sing path')
        total += path.stat().st_size
        if total > MAX_BYTES or len(rows) >= 5000:
            raise ValueError('Prepared sing exceeds source bounds')
        data = path.read_bytes()
        if allow_packet_only and relative in UOT_FILES:
            if path.stat().st_nlink != 1:
                raise ValueError('Cannot upgrade an aliased UoT file')
            if git_blob(data) == UOT_FILES[relative][0]:
                original, state = data, 'original'
            else:
                try:
                    original = transform(relative, data, reverse=True)
                    state = 'current'
                except ValueError:
                    if relative not in PREVIOUS_UOT_FILES:
                        raise
                    for state, projection in (('connected', CONNECTED_UOT_FILES), ('send', SEND_UOT_FILES), ('scalar', SCALAR_UOT_FILES),
                                              ('previous', PREVIOUS_UOT_FILES)):
                        try:
                            original = _transform(relative, data, projection, reverse=True)
                            break
                        except ValueError:
                            continue
                    else:
                        raise ValueError('Unknown prepared UoT source: ' + relative)
            uot_versions[relative] = state
            if state != 'current':
                upgrades[relative] = transform(relative, original)
        elif allow_packet_only and relative in (BUFFER_FILES | ASSOCIATION_FILES | AUTH_FILES | UDPNAT_FILES | CONNECT_FILES | STREAM_COPY_FILES) and git_blob(data) == PATCHES[relative][0]:
            # A prior owned copy may predate either complete fix group. Only
            # exact pristine files may be upgraded, and only after every group
            # and the entire module reverse to the original pinned checksum.
            if path.stat().st_nlink != 1:
                raise ValueError('Cannot upgrade an aliased native buffer file')
            original = data
            upgrades[relative] = transform(relative, data)
            pristine_upgrades.add(relative)
        elif allow_packet_only and relative in PAYLOAD_FILES:
            try:
                original = transform(relative, data, reverse=True)
            except ValueError:
                # Accept only complete published predecessors: write/auth/
                # control, or the earlier association source. Every reverse
                # must recover the same exact original blob before full h1.
                try:
                    original = _transform(relative, data, PAYLOAD_FILES, reverse=True)
                except ValueError:
                    original = _transform(relative, data, ASSOCIATION_FILES, reverse=True)
                if path.stat().st_nlink != 1:
                    raise ValueError('Cannot upgrade an aliased SOCKS payload file')
                upgrades[relative] = transform(relative, original)
        else:
            original = transform(relative, data, reverse=True)
        rows.append((PREFIX + relative, hashlib.sha256(original).hexdigest()))
    if h1(rows) != SUM:
        raise ValueError('Prepared sing differs from its pinned module plus packet synchronization')
    if allow_packet_only:
        # The first release edited conn.go alone. Reject a half-applied
        # upgrade before any on-disk write, even if both blobs are known.
        pair = uot_versions['common/uot/conn.go'], uot_versions['common/uot/conn_wait.go']
        if pair not in (('original', 'original'), ('previous', 'original'), ('scalar', 'current'), ('send', 'current'), ('connected', 'current'), ('current', 'current')):
            raise ValueError('Prepared sing has a partial UoT policy')
    for group in (BUFFER_FILES, ASSOCIATION_FILES, AUTH_FILES, UDPNAT_FILES, CONNECT_FILES, STREAM_COPY_FILES):
        changed = pristine_upgrades.intersection(group)
        if changed and changed != set(group):
            raise ValueError('Prepared sing has a partial UDP capacity, association or authentication policy')
    return upgrades


def extract_verified(archive, target):
    rows, total, seen = [], 0, set()
    with zipfile.ZipFile(archive) as source:
        entries = source.infolist()
        if not entries or len(entries) > 5000:
            raise ValueError('Invalid sing archive size')
        for entry in entries:
            name = entry.filename
            if not name.startswith(PREFIX):
                raise ValueError('sing archive has a foreign module prefix')
            relative = name[len(PREFIX):]
            parts = PurePosixPath(relative)
            if (not relative or str(parts) != relative or '\\' in relative or
                    '\n' in relative or '\r' in relative or '..' in parts.parts or
                    parts.is_absolute() or entry.is_dir() or
                    stat.S_ISLNK(entry.external_attr >> 16) or relative in seen):
                raise ValueError('Unsafe or duplicate sing archive member')
            seen.add(relative)
            total += entry.file_size
            if total > MAX_BYTES or entry.file_size > MAX_BYTES:
                raise ValueError('sing archive exceeds source bounds')
            data = source.read(entry)
            rows.append((name, hashlib.sha256(data).hexdigest()))
            destination = target / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(transform(relative, data))
        if h1(rows) != SUM:
            raise ValueError('Downloaded sing does not match the pinned h1 checksum')
    verify_tree(target)


def module_plan(vendor):
    plan = json.loads(subprocess.check_output(['go', 'mod', 'edit', '-json'], cwd=vendor, text=True))
    requirements = [r for r in plan.get('Require', []) if r['Path'] == MODULE]
    if len(requirements) != 1 or requirements[0]['Version'] != VERSION:
        raise ValueError('Packet synchronization requires the exact pinned sing version')
    replacements = [r for r in plan.get('Replace', []) or [] if r['Old']['Path'] == MODULE]
    expected = {'Old': {'Path': MODULE, 'Version': VERSION}, 'New': {'Path': './' + COPY}}
    if replacements and replacements != [expected]:
        raise ValueError('Refusing an unrelated sing replacement')


def prepare(vendor):
    vendor = vendor.resolve()
    if subprocess.check_output(['git', '-C', str(vendor), 'rev-parse', 'HEAD'], text=True).strip() != CORE:
        raise ValueError('Packet synchronization requires the exact disposable native core')
    module_plan(vendor)
    target = vendor / COPY
    if target.exists() or target.is_symlink():
        upgrades = verify_tree(target, allow_packet_only=True)
        for relative, data in upgrades.items():
            (target / relative).write_bytes(data)
        verify_tree(target)
    else:
        info = json.loads(subprocess.check_output(
            ['go', 'mod', 'download', '-json', MODULE + '@' + VERSION], cwd=vendor, text=True))
        if info.get('Path') != MODULE or info.get('Version') != VERSION or info.get('Sum') != SUM or info.get('Error'):
            raise ValueError('sing download metadata does not match the pinned module')
        with tempfile.TemporaryDirectory(prefix='.routervpn-sing-', dir=vendor) as temporary:
            staged = Path(temporary) / 'module'
            staged.mkdir()
            extract_verified(Path(info['Zip']), staged)
            staged.rename(target)
    subprocess.run(['go', 'mod', 'edit', '-replace=' + MODULE + '@' + VERSION + '=./' + COPY], cwd=vendor, check=True)
    print('Prepared checksum-verified sing UDP endpoints, exact SOCKS authentication, payload read/write contracts, joined SOCKS/CONNECT ownership and complete ciphertext buffers:', VERSION)


def verify(vendor):
    vendor = vendor.resolve()
    module_plan(vendor)
    info = json.loads(subprocess.check_output(['go', 'list', '-m', '-json', MODULE], cwd=vendor, text=True))
    replacement = info.get('Replace') or {}
    if (info.get('Version') != VERSION or replacement.get('Path') != './' + COPY or
            Path(replacement.get('Dir', '')).resolve() != vendor / COPY):
        raise ValueError('Native core lost its verified local sing packet copy')
    verify_tree(vendor / COPY)
