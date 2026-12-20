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

// MaxReadyReplies lets a busy writer subdivide its existing ciphertext
// storage for tunnel-size packets. There is no extra payload allocation.
const MaxReadyReplies = 8 * MaxReplyBatch
const recordsPerSlot = MaxReadyReplies / MaxReplyBatch
const readyStride = (MaxDatagram + PacketOverhead) / recordsPerSlot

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
	return b.newReplyWriter(link, MaxReplyBatch)
}

// NewTunnelReplyWriter also accepts groups of already queued small replies.
// Groups larger than MaxReplyBatch must be disjoint from Payload and fit
// the smaller slots. Ordinary batches can still contain full datagrams.
func (b *ReplyBuffers) NewTunnelReplyWriter(link net.Conn) func([][]byte) error {
	return b.newReplyWriter(link, MaxReadyReplies)
}

func (b *ReplyBuffers) newReplyWriter(link net.Conn, limit int) func([][]byte) error {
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
	push := func(records [][]byte) error {
		if e := d.canReply(); e != nil {
			return e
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
	// Use a single sender. Start it only when there are already two
	// batches to send. The same session owns its lifetime. A continuation
	// cannot overtake a short write, cancellation or failed prefix.
	var work chan [][]byte
	var done chan error
	seal := func(out, in [][]byte) error {
		if err := d.codec.sealReplies(out, in); err != nil {
			d.failOnce.Do(func() { go d.retire() })
			return err
		}
		return nil
	}
	var encrypted [MaxReadyReplies][]byte
	return func(replies [][]byte) error {
		if len(replies) == 0 {
			return nil
		}
		if len(replies) > limit {
			return ErrInvalidPacket
		}
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
		for i, reply := range replies {
			if len(replies) <= MaxReplyBatch {
				if len(reply) > MaxDatagram {
					return ErrInvalidPacket
				}
				encrypted[i] = b[i][:]
			} else {
				if len(reply) > readyStride-PacketOverhead {
					return ErrInvalidPacket
				}
				start := i % recordsPerSlot * readyStride
				encrypted[i] = b[i/recordsPerSlot][start : start+readyStride : start+readyStride]
			}
		}
		if err := d.canReply(); err != nil {
			return err
		}
		records := encrypted[:len(replies)]
		// The sequence state remains serialized. While the socket consumes
		// the first 32 fully sealed records, prepare the second burst in
		// disjoint slots. Both halves are joined before releasing writeMu.
		const prefix = MaxReadyReplies / 2
		if len(records) <= prefix {
			if e := seal(records, replies); e != nil {
				return e
			}
			return push(records)
		}
		if work == nil {
			work = make(chan [][]byte)
			done = make(chan error, 1)
			go func() {
				for {
					select {
					case <-d.done:
						return
					case part := <-work:
						done <- push(part)
					}
				}
			}()
		}
		if e := seal(records[:prefix:prefix], replies[:prefix:prefix]); e != nil {
			return e
		}
		select {
		case <-d.done:
			return net.ErrClosed
		case <-d.writeDeadline.Done():
			return os.ErrDeadlineExceeded
		case work <- records[:prefix:prefix]:
		}
		err := seal(records[prefix:], replies[prefix:])
		if e := <-done; e != nil {
			return e
		}
		if err != nil {
			return err
		}
		return push(records[prefix:])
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
