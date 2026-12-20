//go:build linux && !android

package directaes

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
)

// MaxReplyBatch bounds input and ciphertext storage per active board session.
const MaxReplyBatch = 8

// ReplyBuffers belongs to a single server receive loop. Reserve room in
// each slot for the RTP header and authentication tag. The extra readable
// byte detects an oversized datagram and fits within the tag space.
type ReplyBuffers [MaxReplyBatch][MaxDatagram + PacketOverhead]byte

func (b *ReplyBuffers) Payload(i int) []byte {
	const end = packetHeader + MaxDatagram + 1
	return b[i][packetHeader:end:end]
}

// NewReplyWriter is available only after a successful v2 server handshake.
// A single owner feeds it complete application replies. The listener retains
// ownership of its socket, deadlines and routing. Errors terminate the flow.
// Views from Payload are consumed in place. Do not reuse their slots
// until the writer has sent every record, including any scalar suffix.
func (b *ReplyBuffers) NewReplyWriter(link net.Conn) func([][]byte) error {
	c, ok := link.(*packetLink)
	if b == nil || !ok || c == nil || c.client != nil || c.legacy || c.router == nil || c.data == nil || c.port != 0 {
		return nil
	}
	d := c.data
	factory, ok := c.router.PacketConn.(interface {
		NewPacketReplyWriter(netip.AddrPort, <-chan struct{}) func(context.Context, [][]byte) (int, error)
	})
	if !ok || !d.peer.IsValid() {
		return nil
	}
	send := factory.NewPacketReplyWriter(d.peer, d.done)
	if send == nil {
		return nil
	}
	var encrypted [MaxReplyBatch][]byte
	for i := range encrypted {
		encrypted[i] = b[i][:]
	}
	return func(replies [][]byte) error {
		if len(replies) == 0 {
			return nil
		}
		if len(replies) > MaxReplyBatch {
			return ErrInvalidPacket
		}
		for _, reply := range replies {
			if len(reply) > MaxDatagram {
				return ErrInvalidPacket
			}
		}
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
		if err := d.canReply(); err != nil {
			return err
		}
		records := encrypted[:len(replies)]
		if err := d.codec.sealReplies(records, replies); err != nil {
			d.failOnce.Do(func() { go d.retire() })
			return err
		}
		n := 0
		if len(records) > 1 {
			var err error
			n, err = send(d.writeDeadline.Context(), records)
			if err != nil {
				return err
			}
		}
		if n < 0 || n > len(records) {
			return io.ErrShortWrite
		}
		for _, wire := range records[n:] {
			if err := d.canReply(); err != nil {
				return err
			}
			m, err := d.send(wire)
			if err != nil {
				return err
			}
			if m != len(wire) {
				return io.ErrShortWrite
			}
		}
		return nil
	}
}

func (d *dataPath) canReply() error {
	select {
	case <-d.done:
		return net.ErrClosed
	case <-d.writeDeadline.Done():
		return os.ErrDeadlineExceeded
	default:
		return nil
	}
}

// Sample the clock and enter the cipher once for an already available burst.
// Release the cipher before any socket I/O, including scalar fallback.
func (c *PacketCodec) sealReplies(records, replies [][]byte) error {
	if c == nil || c.state == nil {
		return net.ErrClosed
	}
	s := c.state
	s.tx.mu.Lock()
	defer s.tx.mu.Unlock()
	stamp := s.txTimestamp()
	for i, reply := range replies {
		size := len(reply) + PacketOverhead
		wire, err := s.sealLocked(records[i][:size], reply, stamp, 0)
		if err != nil {
			return err
		}
		records[i] = wire
	}
	return nil
}
