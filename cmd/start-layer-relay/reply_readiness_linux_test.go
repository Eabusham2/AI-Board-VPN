//go:build linux && !android

package main

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"net"
	"os"
	"testing"
	"time"
)

func TestReplyQueueReadiness(t *testing.T) {
	fds, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	f := os.NewFile(uintptr(fds[0]), "private-send")
	defer f.Close()
	defer unix.Close(fds[1])
	raw, e := f.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	if err := readyReply(raw, t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if e = unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); e != nil {
		t.Fatal(e)
	}
	body := bytes.Repeat([]byte{55}, 256)
	n := 0
	for ; n < 512; n++ {
		_, e := unix.Write(fds[0], body)
		if errors.Is(e, unix.EAGAIN) {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	if n == 0 || n == 512 {
		t.Fatal("saturation not established")
	}
	reply := make(chan error, 1)
	hold := func(ctx context.Context, done chan struct{}) {
		go func() { reply <- readyReply(raw, ctx, done) }()
		select {
		case <-time.After(3 * time.Millisecond):
		case err := <-reply:
			t.Fatal("early return", err)
		}
	}
	result := func(want error) {
		select {
		case err := <-reply:
			if !errors.Is(err, want) {
				t.Fatal(err, want)
			}
		case <-time.After(time.Second):
			t.Fatal("stuck listener")
		}
	}
	cancel, stop := context.WithCancel(t.Context())
	hold(cancel, nil)
	stop()
	result(context.Canceled)
	dead := make(chan struct{})
	hold(t.Context(), dead)
	close(dead)
	result(net.ErrClosed)
	hold(t.Context(), nil)
	for i := 0; i < n; i++ {
		buf := make([]byte, len(body))
		got, e := unix.Read(fds[1], buf)
		if e != nil || got != len(body) || !bytes.Equal(buf, body) {
			t.Fatal(i, got, e)
		}
	}
	result(nil)
	if got, e := unix.Write(fds[0], body); e != nil || got != len(body) {
		t.Fatal(got, e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	if e = readyReply(raw, t.Context(), nil); e == nil {
		t.Fatal("closed descriptor")
	}
}
