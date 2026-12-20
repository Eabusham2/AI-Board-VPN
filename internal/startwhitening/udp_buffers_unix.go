//go:build !windows

package startwhitening

import (
	"runtime"
	"syscall"
)

func setUDPBuffers(fd uintptr) error {
	for _, option := range [...]int{syscall.SO_SNDBUF, syscall.SO_RCVBUF} {
		if runtime.GOOS == "linux" {
			// The platform callback runs first. Linux reports twice the
			// requested bytes, so preserve a larger existing grant on each
			// direction independently, including the protected tunnel socket.
			current, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, option)
			if err == nil && current >= 2*UDPSocketBufferBytes {
				continue
			}
		}
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, option, UDPSocketBufferBytes); err != nil {
			return err
		}
	}
	return nil
}
