//go:build linux && !android

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
	"router-vpn/internal/directaes"
)

// segmentReplies operates on already-authenticated ciphertext records for one
// client. Scatter/gather borrows each input until WriteBatch returns. Only
// equal-size datagrams and a possibly shorter tail can share a UDP segment.
func segmentReplies(peer *net.UDPAddr, done <-chan struct{}, send func([]ipv4.Message, int) (int, error)) func(context.Context, [][]byte) (int, error) {
	plain := replySender(peer, done, send)
	var slots [directaes.MaxReadyReplies / 2]ipv4.Message
	var ctrl [directaes.MaxReadyReplies / 2][32]byte
	var ends [directaes.MaxReadyReplies / 2]int
	disabled := false
	return func(ctx context.Context, packets [][]byte) (int, error) {
		if disabled || len(packets) < 2 || len(packets) > len(slots) {
			return plain(ctx, packets)
		}
		groups := 0
		for i := 0; i < len(packets); {
			size := len(packets[i])
			if size == 0 || size > 65507 {
				clear(slots[:groups])
				return 0, io.ErrShortWrite
			}
			limit := min(len(packets), i+65507/size)
			j := i + 1
			for j < limit && len(packets[j]) == size {
				j++
			}
			if j < limit && len(packets[j]) != 0 && len(packets[j]) < size {
				j++
			}
			msg := &slots[groups]
			*msg = ipv4.Message{Addr: peer, Buffers: packets[i:j:j]}
			if j-i > 1 {
				b := ctrl[groups][:unix.CmsgSpace(2)]
				hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
				hdr.Level = unix.SOL_UDP
				hdr.Type = unix.UDP_SEGMENT
				hdr.SetLen(unix.CmsgLen(2))
				binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], uint16(size))
				msg.OOB = b
			}
			ends[groups] = j
			groups++
			i = j
		}
		defer clear(slots[:groups])
		if groups == len(packets) {
			return plain(ctx, packets)
		}
		accepted := 0
		for start := 0; start < groups; {
			select {
			case <-done:
				return accepted, net.ErrClosed
			case <-ctx.Done():
				return accepted, context.Cause(ctx)
			default:
			}
			n, err := send(slots[start:groups], syscall.MSG_DONTWAIT)
			if n == -1 && err != nil {
				n = 0
			}
			if n < 0 || n > groups-start {
				return accepted, io.ErrShortWrite
			}
			for i := start; i < start+n; i++ {
				want := 0
				for _, b := range slots[i].Buffers {
					want += len(b)
				}
				if slots[i].N != want && err == nil {
					return ends[start+n-1], io.ErrShortWrite
				}
			}
			start += n
			if n > 0 {
				accepted = ends[start-1]
			}
			if err != nil {
				if unavailable(err) || errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EIO) || errors.Is(err, syscall.ENOPROTOOPT) {
					disabled = true
					count, e := plain(ctx, packets[accepted:])
					return accepted + count, e
				}
				if errors.Is(err, syscall.EAGAIN) {
					return accepted, nil
				}
				return accepted, err
			}
			if n == 0 {
				return accepted, io.ErrNoProgress
			}
		}
		return accepted, nil
	}
}
