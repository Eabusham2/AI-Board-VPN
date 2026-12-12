//go:build linux

package main

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Exercise the actual status capture, without opening an interface, launching
// an observer or requiring a controller. Simulate contention between the
// device preference check and admission to the native MTU view.
func TestLinuxMTUStatusAppLockUsesPollDeadline(t *testing.T) {
	a := new(app)
	a.mu.Lock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	type response struct {
		handled bool
		err     error
	}
	done := make(chan response, 1)
	go func() {
		_, handled, err := captureDesktopLinuxMTUView(ctx, a, "")
		done <- response{handled, err}
	}()
	select {
	case result := <-done:
		a.mu.Unlock()
		if !result.handled || !errors.Is(result.err, context.DeadlineExceeded) {
			t.Fatalf("lost the original deadline at Linux MTU admission, got %+v", result)
		}
	case <-time.After(2 * time.Second):
		a.mu.Unlock()
		<-done
		t.Fatal("the Linux MTU poll still waited for app.mu after its deadline")
	}
	if _, found := sessionTrackers.Load(a); found {
		t.Fatal("expired MTU status read created a session tracker")
	}
}
