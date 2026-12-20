package mobilepq

import (
	"context"
	"errors"
	"testing"
)

func TestConfirmFirstHandshake(t *testing.T) {
	for _, tc := range []struct {
		label                  string
		immediate, stale, stop bool
	}{
		{"already established", true, false, false}, {"confirmed after wake", false, false, false},
		{"retired", false, true, false}, {"cancelled", false, false, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			attempts, observations := 0, 0
			begin := func() {
				attempts++
				if tc.stop {
					cancel()
				}
			}
			ready := func() bool { observations++; return tc.immediate || observations > 2 }
			current := func() bool { return !tc.stale || attempts == 0 }
			err := ConfirmFirstHandshake(ctx, begin, ready, current)
			if tc.stop || tc.stale {
				if !errors.Is(err, ErrStopped) {
					t.Fatal("admitted retired key owner")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.immediate && attempts != 0 || !tc.immediate && attempts != 1 {
				t.Fatal("unexpected handshake request count", attempts)
			}
		})
	}
}
