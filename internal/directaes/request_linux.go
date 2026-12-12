//go:build linux && !android

package directaes

import (
	"encoding/binary"
	"net"
	"os"
)

// NewReadyRequests borrows the authenticated server queue for one reader.
// The caller has already checked the first datagram's service port. Its
// callback must finish with all views before returning.
// Never wait to fill a batch or publish an unverified destination.
func NewReadyRequests(link net.Conn, port uint16) func([]byte, func([][]byte) error) error {
	c, ok := link.(*packetLink)
	if !ok || c.client != nil || c.legacy || c.router == nil || c.data == nil || c.port != 0 || port == 0 {
		return nil
	}
	d := c.data
	var views [MaxReplyBatch][]byte
	var held [MaxReplyBatch - 1]*packetSlot
	return func(first []byte, send func([][]byte) error) error {
		d.readMu.Lock()
		defer d.readMu.Unlock()
		views[0] = first
		count := 1
		var failure error
		defer func() {
			for i, slot := range held[:count-1] {
				slot.payload = nil
				d.available <- slot
				held[i] = nil
			}
			clear(views[:count])
		}()
		for count < len(views) && d.pending == nil && len(d.ready) != 0 {
			select {
			case <-d.done:
				return net.ErrClosed
			case <-d.readDeadline.Done():
				return os.ErrDeadlineExceeded
			case msg := <-d.ready:
				if len(msg.payload) < 2 || binary.BigEndian.Uint16(msg.payload[:2]) != port {
					msg.payload = nil
					d.available <- msg
					failure = ErrInvalidPacket
					goto flush
				}
				held[count-1] = msg
				views[count] = msg.payload[2:]
				count++
			default:
				goto flush
			}
		}
	flush:
		select {
		case <-d.done:
			return net.ErrClosed
		case <-d.readDeadline.Done():
			return os.ErrDeadlineExceeded
		default:
		}
		if err := send(views[:count]); err != nil {
			return err
		}
		return failure
	}
}
