//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRosenpassOwnedEventLifetime(t *testing.T) {
	register, events, stop := watchRosenpassOutputs()
	if register == nil {
		t.Fatal("Linux event source missing")
	}
	defer stop()
	dir := t.TempDir()
	foreign := t.TempDir()
	register(dir)
	write := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("nonsecret filesystem event fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	expect := func() {
		t.Helper()
		select {
		case <-events:
		case <-time.After(time.Second):
			t.Fatal("completed file did not wake the owner")
		}
	}
	quiet := func() {
		t.Helper()
		select {
		case <-events:
			t.Fatal("unrelated wakeup")
		case <-time.After(25 * time.Millisecond):
		}
	}
	write(filepath.Join(foreign, "wg.psk"))
	write(filepath.Join(dir, "settings"))
	write(filepath.Join(dir, "wg.psk.tmp"))
	quiet()
	if err := os.Rename(filepath.Join(dir, "wg.psk.tmp"), filepath.Join(dir, "wg.psk")); err != nil {
		t.Fatal(err)
	}
	expect()
	f, err := os.Create(filepath.Join(dir, "awg.psk"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("pending")
	quiet()
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	expect()
	ended := make(chan struct{})
	go func() { stop(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("descriptor did not join on stop")
	}
	write(filepath.Join(dir, "wg.psk"))
	quiet()
}
