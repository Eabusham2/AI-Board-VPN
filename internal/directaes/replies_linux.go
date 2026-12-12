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

// NewReplyWriter is available only after a successful v2 server handshake.
// A single owner feeds it complete application replies. The listener retains
// ownership of its socket, deadlines and routing. Errors terminate the flow.
func NewReplyWriter(link net.Conn) func([][]byte) error {
	c, ok := link.(*packetLink)
	if !ok || c.client != nil || c.legacy || c.router == nil || c.data == nil || c.port != 0 {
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
		if len(replies) == 1 {
			_, err := d.write(0, replies[0])
			return err
		}
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
		if err := d.canReply(); err != nil {
			return err
		}
		for i, reply := range replies {
			if cap(encrypted[i]) < len(reply)+PacketOverhead {
				size := 1536
				if len(reply)+PacketOverhead > size {
					size = MaxDatagram + PacketOverhead
				}
				encrypted[i] = make([]byte, 0, size)
			}
			// Each call consumes a distinct sequence number. Never re-seal a
			// suffix when a partial send leaves some ciphertext outstanding.
			wire, err := d.codec.Seal(encrypted[i], reply)
			if err != nil {
				d.failOnce.Do(func() { go d.retire() })
				return err
			}
			encrypted[i] = wire
		}
		records := encrypted[:len(replies)]
		n, err := send(d.writeDeadline.Context(), records)
		if err != nil {
			return err
		}
		if n < 0 || n > len(records) {
			return io.ErrShortWrite
		}
		for _, wire := range records[n:] {
			if err = d.canReply(); err != nil {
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
