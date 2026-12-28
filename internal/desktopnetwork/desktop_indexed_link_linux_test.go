//go:build linux

package desktopnetwork

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestIndexedLinkEnvelope(t *testing.T) {
	const idx = 14
	request := linuxLinkRequest(idx)
	if len(request) != 40 || binary.LittleEndian.Uint32(request) != 40 || binary.LittleEndian.Uint16(request[4:]) != syscall.RTM_GETLINK || binary.LittleEndian.Uint16(request[6:]) != syscall.NLM_F_REQUEST || binary.LittleEndian.Uint32(request[8:]) != 1 || binary.LittleEndian.Uint32(request[20:]) != idx {
		t.Fatal("exact link query changed")
	}
	data := make([]byte, 32)
	binary.LittleEndian.PutUint32(data, 32)
	binary.LittleEndian.PutUint16(data[4:], syscall.RTM_NEWLINK)
	binary.LittleEndian.PutUint32(data[8:], 1)
	binary.LittleEndian.PutUint32(data[12:], 79)
	binary.LittleEndian.PutUint32(data[20:], idx)
	sender := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	got, err := linuxLinkRecord(data, 0, sender, 79, idx)
	if err != nil || len(got) != 16 {
		t.Fatalf("valid single original reply refused: %v", err)
	}
	reject := func(b []byte, flags int, from syscall.Sockaddr) {
		t.Helper()
		if _, err := linuxLinkRecord(b, flags, from, 79, idx); err == nil {
			t.Fatal("accepted a partial, foreign or substituted reply")
		}
	}
	reject(nil, 0, sender)
	reject(data, syscall.MSG_TRUNC, sender)
	reject(data, syscall.MSG_CTRUNC, sender)
	reject(data, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Pid: 79})
	reject(data, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 4})
	reject(data, 0, &syscall.SockaddrInet4{})
	reject(append(append([]byte{}, data...), data...), 0, sender)
	reject(append(append([]byte{}, data...), 0), 0, sender)
	for _, off := range []int{0, 4, 6, 8, 12, 20} {
		bad := append([]byte{}, data...)
		bad[off] ^= 2
		reject(bad, 0, sender)
	}
	for _, kind := range []uint16{syscall.NLMSG_DONE, syscall.NLMSG_ERROR, syscall.NLMSG_OVERRUN, syscall.RTM_NEWADDR} {
		bad := append([]byte{}, data...)
		binary.LittleEndian.PutUint16(bad[4:], kind)
		reject(bad, 0, sender)
	}
}

func TestIndexedLinkMatchesLinux(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	prior, err := linuxInterfaceContextSnapshot(ctx, lo.Index)
	// The standard library omits a loopback device's all-zero hardware
	// address. Compare every field, including that address, to the original
	// kernel dump below.
	if err != nil || prior == nil || lo.Name != prior.Name || lo.Index != prior.Index || lo.MTU != prior.MTU || lo.Flags != prior.Flags {
		t.Fatalf("link differs: %v", err)
	}
	got, addresses, err := interfaceContextNative(ctx, lo.Index)
	if err != nil || !sameInterface(got, prior) {
		t.Fatalf("address read changed link: %v", err)
	}
	full, other, err := linuxInterfaceContext(ctx, lo.Index, linuxDump)
	if err != nil || !sameInterface(full, got) || len(other) != len(addresses) {
		t.Fatalf("mismatch vs full inventory: %v", err)
	}
	for i := range other {
		if other[i].String() != addresses[i].String() {
			t.Fatal("address changed")
		}
	}
	for _, n := range []int{-1, 0, 1<<31 - 1} {
		if _, err := linuxLinkByIndex(ctx, n); err == nil {
			t.Fatal("invalid or missing identity")
		}
	}
	if _, err := linuxLinkByIndex(nil, lo.Index); err == nil {
		t.Fatal("missing original context")
	}
	cancel()
	if _, err := linuxLinkByIndex(ctx, lo.Index); err == nil {
		t.Fatal("expired user context")
	}
}
func linuxInterfaceContextSnapshot(ctx context.Context, index int) (*net.Interface, error) {
	raw, err := linuxLinkByIndex(ctx, index)
	if err != nil {
		return nil, err
	}
	return linuxNativeInterface(raw)
}

func TestIndexedLateReadKeepsOriginalDeadline(t *testing.T) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "private-empty-route")
	defer f.Close()
	if data, ready, e := linuxReadyLink(fd, 1, 1); e != nil || ready || len(data) != 0 {
		t.Fatalf("unavailable response must stay pending: %v", e)
	}
	ctx, stop := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer stop()
	result, err := linuxReceiveRoute(ctx, f, 1, 1)
	if len(result) != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("receive ignored the caller's deadline: %v", err)
	}
	if _, e := f.Stat(); !errors.Is(e, os.ErrClosed) {
		t.Fatal("canceled receive retained its descriptor")
	}
}
