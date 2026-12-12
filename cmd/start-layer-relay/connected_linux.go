//go:build linux && !android && (arm64 || amd64)

package main

import (
	"io"
	"net"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"router-vpn/internal/directaes"
)

// The connected, private backend has a single fixed source. Unlike the
// shared listener, it needs no source address or ancillary data. Keep one
// set of iovecs for this receive loop and let the Go poller own the fd.
type replyMmsg struct {
	header unix.Msghdr
	size   uint32
	_      uint32
}

type connectedReplies struct {
	conn    syscall.RawConn
	msgs    [directaes.MaxReplyBatch]replyMmsg
	vec     [directaes.MaxReplyBatch]unix.Iovec
	receive func(uintptr) bool
	count   int
	errno   syscall.Errno
}

func connectedReplyReader(u *net.UDPConn, buffers *directaes.ReplyBuffers) func([]ipv4.Message, int) (int, error) {
	raw, err := u.SyscallConn()
	if err != nil {
		return ipv4.NewPacketConn(u).ReadBatch
	}
	return newConnectedReplies(raw, buffers).read
}

func newConnectedReplies(raw syscall.RawConn, buffers *directaes.ReplyBuffers) *connectedReplies {
	r := &connectedReplies{conn: raw}
	for i := range r.msgs {
		p := buffers.Payload(i)
		r.vec[i].Base = &p[0]
		r.vec[i].SetLen(len(p))
		r.msgs[i].header.Iov = &r.vec[i]
		r.msgs[i].header.SetIovlen(1)
	}
	r.receive = r.poll
	return r
}

func (r *connectedReplies) poll(fd uintptr) bool {
	for {
		n, _, errno := unix.Syscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.msgs[0])), uintptr(len(r.msgs)), unix.MSG_DONTWAIT, 0, 0)
		if errno == unix.EINTR {
			continue
		}
		r.count, r.errno = int(n), errno
		return errno != unix.EAGAIN
	}
}

func (r *connectedReplies) read(out []ipv4.Message, flags int) (int, error) {
	if flags != 0 || len(out) != len(r.msgs) {
		return 0, unix.EINVAL
	}
	r.count, r.errno = 0, 0
	if err := r.conn.Read(r.receive); err != nil {
		return 0, err
	}
	if r.errno != 0 {
		return 0, os.NewSyscallError("recvmmsg", r.errno)
	}
	if r.count < 0 || r.count > len(out) {
		return 0, io.ErrShortBuffer
	}
	// The kernel overwrites msg_len and msg_flags for every returned slot.
	// Never expose a stale descriptor from the rest of a previous burst.
	for i := 0; i < r.count; i++ {
		out[i].N = int(r.msgs[i].size)
		out[i].Flags = int(r.msgs[i].header.Flags)
	}
	return r.count, nil
}
