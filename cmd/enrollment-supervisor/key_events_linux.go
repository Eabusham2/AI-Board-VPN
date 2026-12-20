//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"sync"
	"syscall"
)

// One nonblocking descriptor covers only this supervisor's original job
// directories. Removing a directory retires its watch in the kernel. A
// notification carries no key bytes or peer selection into the main loop.
func watchRosenpassOutputs() (func(string), <-chan struct{}, func()) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, nil, func() {}
	}
	file := os.NewFile(uintptr(fd), "rosenpass-output-events")
	if file == nil {
		_ = syscall.Close(fd)
		return nil, nil, func() {}
	}
	raw, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return nil, nil, func() {}
	}
	register := func(dir string) {
		// Do not follow a substituted directory. Failure loses only the wakeup,
		// not the verified fallback reconciliation.
		_ = raw.Control(func(handle uintptr) {
			_, _ = syscall.InotifyAddWatch(int(handle), dir, syscall.IN_ONLYDIR|syscall.IN_DONT_FOLLOW|syscall.IN_MOVED_TO|syscall.IN_CLOSE_WRITE)
		})
	}
	updated := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf [4096]byte
		for {
			n, e := file.Read(buf[:])
			if e != nil || n <= 0 {
				return
			}
			if rosenpassOutputEvent(buf[:n]) {
				select {
				case updated <- struct{}{}:
				default:
				}
			}
		}
	}()
	var once sync.Once
	return register, updated, func() { once.Do(func() { _ = file.Close(); <-done }) }
}

func rosenpassOutputEvent(b []byte) bool {
	const header = syscall.SizeofInotifyEvent
	for len(b) >= header {
		mask := binary.NativeEndian.Uint32(b[4:8])
		n := binary.NativeEndian.Uint32(b[12:16])
		b = b[header:]
		if uint64(n) > uint64(len(b)) {
			return false
		}
		if mask&syscall.IN_Q_OVERFLOW != 0 {
			return true
		}
		if mask&syscall.IN_ISDIR == 0 && mask&(syscall.IN_CLOSE_WRITE|syscall.IN_MOVED_TO) != 0 {
			name := bytes.TrimRight(b[:n], "\x00")
			if bytes.Equal(name, []byte("wg.psk")) || bytes.Equal(name, []byte("awg.psk")) {
				return true
			}
		}
		b = b[n:]
	}
	return false
}
