package directaes

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/dtls/v4"
	"github.com/pion/dtls/v4/pkg/crypto/ciphersuite"
	"github.com/pion/dtls/v4/pkg/protocol"
	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
)

const (
	packetHeader   = 12
	PacketOverhead = packetHeader + 16
	// Re-establish well before RFC 7714's 2^48 limit. Both attempted opens
	// and the actual authenticated rollover index are bounded independently.
	packetLimit = 1 << 31
	packetType  = 96
)

var (
	ErrInvalidPacket = errors.New("invalid authenticated datagram")
	ErrKeyExpired    = errors.New("direct AES packet key exhausted, establish a fresh handshake")
)

// PacketCodec maps each message to one SRTP packet. Copies share the same
// counters, replay state and lifetime. Neither method performs socket I/O.
type PacketCodec struct{ state *packetState }
type packetState struct {
	tx, rx  direction
	expired atomic.Bool
	born    time.Time
}
type direction struct {
	mu        sync.Mutex
	ctx       *srtp.Context
	header    rtp.Header
	ssrc      uint32
	next      uint64
	timestamp uint32
}

// NewPacketCodec binds exactly one sender and one receiver to a completed
// direct AES association. Its DTLS link remains owned by the caller.
func NewPacketCodec(link net.Conn) (*PacketCodec, error) {
	c, ok := link.(*packetLink)
	if !ok || c == nil {
		return nil, errors.New("an authenticated direct DTLS association is required")
	}
	c.codecMu.Lock()
	defer c.codecMu.Unlock()
	if c.retired {
		return nil, net.ErrClosed
	}
	if c.codec != nil {
		return nil, errors.New("a packet codec already owns this association")
	}
	profile, selected := c.SelectedSRTPProtectionProfile()
	state, ready := c.ConnectionState()
	mki, known := c.RemoteSRTPMasterKeyIdentifier()
	if !ready || !selected || profile != dtls.SRTP_AEAD_AES_256_GCM ||
		state.NegotiatedVersion() != protocol.Version1_3 ||
		state.CipherSuiteID != ciphersuite.TLS_AES_256_GCM_SHA384 ||
		string(state.IdentityHint) != identity || state.KeyUsage == nil ||
		state.KeyUsage.WriteEpoch < 3 || state.KeyUsage.ReadEpoch < 3 || !known || len(mki) != 0 {
		return nil, errors.New("no authenticated DTLS 1.3 AES-256-GCM SRTP profile")
	}
	client := state.Role() == dtls.RoleClient
	cfg := srtp.Config{Profile: srtp.ProtectionProfileAeadAes256Gcm}
	if err := cfg.ExtractSessionKeysFromDTLS(&state, client); err != nil {
		return nil, err
	}
	defer clear(cfg.Keys.LocalMasterKey)
	defer clear(cfg.Keys.RemoteMasterKey)
	defer clear(cfg.Keys.LocalMasterSalt)
	defer clear(cfg.Keys.RemoteMasterSalt)

	// Independently derive public stream identifiers and starting counters.
	// The only SRTP keys and salts come from Pion's RFC 5764 extractor above.
	ids, err := state.ExportKeyingMaterial("EXPORTER-router-vpn-srtp-streams-v1", nil, 20)
	if err != nil {
		return nil, err
	}
	defer clear(ids)
	local, peer := ids[:10], ids[10:]
	if !client {
		local, peer = peer, local
	}
	s := &packetState{born: time.Now()}
	s.tx.ssrc = binary.BigEndian.Uint32(local)
	s.rx.ssrc = binary.BigEndian.Uint32(peer)
	if s.tx.ssrc == 0 || s.rx.ssrc == 0 || s.tx.ssrc == s.rx.ssrc {
		return nil, errors.New("SRTP stream identifier collision")
	}
	// Begin in the low half so an initial lost burst cannot immediately span a rollover.
	s.tx.next = uint64(binary.BigEndian.Uint16(local[4:6]) & 0x7fff)
	s.tx.timestamp = binary.BigEndian.Uint32(local[6:])
	s.tx.ctx, err = srtp.CreateContext(cfg.Keys.LocalMasterKey, cfg.Keys.LocalMasterSalt, cfg.Profile)
	if err != nil {
		return nil, err
	}
	s.rx.ctx, err = srtp.CreateContext(cfg.Keys.RemoteMasterKey, cfg.Keys.RemoteMasterSalt, cfg.Profile, srtp.SRTPReplayProtection(128))
	if err != nil {
		return nil, err
	}
	c.codec = s
	return &PacketCodec{state: s}, nil
}

func (s *packetState) release() {
	s.tx.mu.Lock()
	s.rx.mu.Lock()
	s.tx.ctx = nil
	s.rx.ctx = nil
	s.rx.mu.Unlock()
	s.tx.mu.Unlock()
}

// Close revokes both directions. A new codec requires a new handshake.
func (c *PacketCodec) Close() error {
	if c != nil && c.state != nil {
		c.state.release()
	}
	return nil
}

func (s *packetState) reserve(d *direction) error {
	if d.ctx == nil {
		return net.ErrClosed
	}
	if s.expired.Load() || d.next >= packetLimit {
		s.expired.Store(true)
		return ErrKeyExpired
	}
	d.next++
	return nil
}

func output(dst []byte, size int) ([]byte, error) {
	if dst == nil {
		return make([]byte, size), nil
	}
	if cap(dst) < size {
		return nil, io.ErrShortBuffer
	}
	return dst[:size], nil
}

// Seal writes an authenticated packet into caller-owned storage. dst must be
// disjoint from plain and have room for PacketOverhead, or be nil to allocate.
func (c *PacketCodec) Seal(dst, plain []byte) ([]byte, error) {
	return c.seal(dst, plain, 0)
}

// A bound service adds an authenticated selector before the payload. Write
// both directly into the cipher's input instead of retaining a plaintext frame.
func (c *PacketCodec) seal(dst, plain []byte, port uint16) ([]byte, error) {
	if c == nil || c.state == nil {
		return nil, net.ErrClosed
	}
	size := len(plain)
	if port != 0 {
		size += 2
	}
	if size > MaxDatagram {
		return nil, ErrInvalidPacket
	}
	out, err := output(dst, size+PacketOverhead)
	if err != nil {
		return nil, err
	}
	s := c.state
	d := &s.tx
	d.mu.Lock()
	defer d.mu.Unlock()
	return s.sealLocked(out, plain, s.txTimestamp(), port)
}

func (s *packetState) txTimestamp() uint32 {
	return s.tx.timestamp + uint32(time.Since(s.born)/time.Millisecond*90)
}

// The caller holds tx.mu and provides room for the tag. Plain is either
// disjoint from out or already at its exact payload position in out.
// Each packet has its own index, including packets with a common timestamp.
func (s *packetState) sealLocked(out, plain []byte, stamp uint32, port uint16) ([]byte, error) {
	d := &s.tx
	if err := s.reserve(d); err != nil {
		return nil, err
	}
	d.header = rtp.Header{Version: 2, PayloadType: packetType, SSRC: d.ssrc,
		SequenceNumber: uint16(d.next - 1), Timestamp: stamp}
	if _, err := d.header.MarshalTo(out); err != nil {
		return nil, err
	}
	start := packetHeader
	if port != 0 {
		binary.BigEndian.PutUint16(out[start:], port)
		start += 2
	}
	copy(out[start:], plain)
	wire, err := d.ctx.EncryptRTP(out[:0], out[:start+len(plain)], &d.header)
	if err != nil {
		clear(out)
		s.expired.Store(true)
		return nil, err
	}
	return wire, nil
}

// Open returns only authenticated application bytes. dst must be disjoint
// from wire with cap at least len(wire), or nil to allocate. Never interpret
// a rejected header as an instruction to create or move an association.
func (c *PacketCodec) Open(dst, wire []byte) ([]byte, error) {
	if c == nil || c.state == nil {
		return nil, net.ErrClosed
	}
	s := c.state
	d := &s.rx
	if len(wire) < PacketOverhead || len(wire) > MaxDatagram+PacketOverhead ||
		wire[0] != 0x80 || wire[1] != packetType || binary.BigEndian.Uint32(wire[8:12]) != d.ssrc {
		return nil, ErrInvalidPacket
	}
	out, err := output(dst, len(wire))
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err = s.reserve(d); err != nil {
		return nil, err
	}
	rtpPacket, err := d.ctx.DecryptRTP(out[:0], wire, &d.header)
	if err != nil {
		return nil, ErrInvalidPacket
	}
	if roc, ok := d.ctx.ROC(d.ssrc); !ok || uint64(roc)<<16 >= packetLimit {
		clear(out)
		s.expired.Store(true)
		return nil, ErrKeyExpired
	}
	return rtpPacket[packetHeader:len(rtpPacket):len(rtpPacket)], nil
}
