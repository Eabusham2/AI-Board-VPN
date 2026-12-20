package mobilepq

import (
	"context"
	"errors"
	"time"
)

// ConfirmFirstHandshake keeps application SYNs out of the peer's staging queue
// while the other end adopts the negotiated PSK. The native peer owns all
// handshake timers. This function never repeats a handshake, sends user data,
// changes a key, or calls a second dialer.
func ConfirmFirstHandshake(ctx context.Context, begin func(), ready, current func() bool) error {
	if ctx == nil || begin == nil || ready == nil || current == nil || ctx.Err() != nil || !current() {
		return ErrStopped
	}
	if ready() {
		return nil
	}
	begin()
	limit, cancel := context.WithTimeout(ctx, InitialKeyTimeout)
	defer cancel()
	delay := time.Millisecond
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		if ctx.Err() != nil || !current() {
			return ErrStopped
		}
		if ready() {
			return nil
		}
		select {
		case <-limit.Done():
			if ctx.Err() != nil {
				return ErrStopped
			}
			return errors.New("initial PQ tunnel handshake did not complete")
		case <-timer.C:
			delay = min(delay*2, 20*time.Millisecond)
			timer.Reset(delay)
		}
	}
}
