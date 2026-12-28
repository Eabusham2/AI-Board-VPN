//go:build linux

package desktopnetwork

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

// Identity checks ask for one link by its captured index. Ask the kernel
// to omit traffic statistics, which are not part of the saved identity.
// Inventory and retirement requests still use complete multipart dumps.
func linuxLinkRequest(index int) []byte {
	var b [syscall.NLMSG_HDRLEN + syscall.SizeofIfInfomsg + 8]byte
	binary.LittleEndian.PutUint32(b[:], uint32(len(b)))
	binary.LittleEndian.PutUint16(b[4:], syscall.RTM_GETLINK)
	binary.LittleEndian.PutUint16(b[6:], syscall.NLM_F_REQUEST)
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[20:], uint32(index))
	const iflaExtMask, skipStats = 29, 1 << 3 // IFLA_EXT_MASK, RTEXT_FILTER_SKIP_STATS
	binary.LittleEndian.PutUint16(b[32:], 8)
	binary.LittleEndian.PutUint16(b[34:], iflaExtMask)
	binary.LittleEndian.PutUint32(b[36:], skipStats)
	return b[:]
}

func linuxLinkByIndex(ctx context.Context, index int) ([]byte, error) {
	if index <= 0 || uint64(index) > 0x7fffffff {
		return nil, errors.New("Linux link has no valid original index")
	}
	return linuxRouteResponse(ctx, linuxLinkRequest(index), index)
}

func linuxLinkRecord(b []byte, flags int, sender syscall.Sockaddr, port uint32, index int) ([]byte, error) {
	from, ok := sender.(*syscall.SockaddrNetlink)
	if !ok || from == nil || from.Family != syscall.AF_NETLINK || from.Pid != 0 || from.Groups != 0 || port == 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 ||
		len(b) < syscall.NLMSG_HDRLEN+syscall.SizeofIfInfomsg || int(binary.LittleEndian.Uint32(b)) != len(b) || len(b)%4 != 0 ||
		binary.LittleEndian.Uint16(b[4:]) != syscall.RTM_NEWLINK || binary.LittleEndian.Uint16(b[6:]) != 0 ||
		binary.LittleEndian.Uint32(b[8:]) != 1 || binary.LittleEndian.Uint32(b[12:]) != port ||
		index <= 0 || uint64(index) > 0x7fffffff || binary.LittleEndian.Uint32(b[20:]) != uint32(index) {
		return nil, errors.New("Linux link reply lost its original kernel identity or framing")
	}
	// The pooled receive buffer is cleared before its next use.
	return append([]byte(nil), b[syscall.NLMSG_HDRLEN:]...), nil
}

func linuxDumpRequest(ctx context.Context, request int) ([]byte, error) {
	var message [17]byte
	binary.LittleEndian.PutUint32(message[:], uint32(len(message)))
	binary.LittleEndian.PutUint16(message[4:], uint16(request))
	binary.LittleEndian.PutUint16(message[6:], syscall.NLM_F_DUMP|syscall.NLM_F_REQUEST)
	binary.LittleEndian.PutUint32(message[8:], 1)
	message[16] = syscall.AF_UNSPEC
	return linuxRouteResponse(ctx, message[:], 0)
}

// Open a fresh, operation-owned, nonblocking route socket. Linux assigns
// the private port on the first send. Verify that assignment before reading
// any reply. A request socket never subscribes to notification groups.
func linuxRouteResponse(ctx context.Context, message []byte, index int) (result []byte, failure error) {
	if ctx == nil {
		return nil, errors.New("Linux network dump lost its original caller")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			failure = errors.Join(failure, syscall.Close(fd), ctx.Err())
		}
	}()
	destination := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = syscall.Sendto(fd, message, 0, destination); err != nil {
		return nil, err
	}
	address, err := syscall.Getsockname(fd)
	if err != nil {
		return nil, err
	}
	local, ok := address.(*syscall.SockaddrNetlink)
	if !ok || local.Family != syscall.AF_NETLINK || local.Pid == 0 || local.Groups != 0 {
		return nil, errors.New("Linux network dump lost its original port")
	}
	// A unicast GETLINK reply normally arrives during sendto. Try exactly
	// one nonblocking read before paying for poll registration. The original
	// descriptor can still be handed to the cancellable reader if it is late.
	if index != 0 {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		data, ready, readErr := linuxReadyLink(fd, local.Pid, index)
		if ready {
			return data, readErr
		}
	}
	// Hand ownership to os.File once, before the cancellation callback can
	// run. Its close must never race another close of a recycled descriptor.
	file := os.NewFile(uintptr(fd), "original-network-dump")
	if file == nil {
		return nil, errors.New("Linux route descriptor unavailable")
	}
	fd = -1
	return linuxReceiveRoute(ctx, file, local.Pid, index)
}

func linuxReadyLink(fd int, port uint32, index int) ([]byte, bool, error) {
	buffer := linuxDumpBuffers.Get().(*linuxDumpBuffer)
	defer linuxDumpBuffers.Put(buffer)
	n, _, flags, from, err := syscall.Recvmsg(fd, buffer[:], nil, syscall.MSG_DONTWAIT)
	if err == syscall.EAGAIN || err == syscall.EINTR {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if n < 1 || n > len(buffer) {
		return nil, true, errors.New("Linux link response size invalid")
	}
	defer clear(buffer[:n])
	row, err := linuxLinkRecord(buffer[:n], flags, from, port, index)
	return row, true, err
}

func linuxDumpDatagram(data []byte, flags int, sender syscall.Sockaddr, port uint32) (bool, error) {
	from, ok := sender.(*syscall.SockaddrNetlink)
	if !ok || from.Pid != 0 || len(data) < syscall.NLMSG_HDRLEN || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return false, errors.New("Linux network dump lost its complete original kernel datagram")
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return false, err
	}
	if err := linuxNetworkFraming(data, messages); err != nil {
		return false, err
	}
	done := false
	for _, message := range messages {
		if done || message.Header.Seq != 1 || message.Header.Pid != port || message.Header.Flags&0x10 != 0 || message.Header.Type == syscall.NLMSG_ERROR || message.Header.Type == syscall.NLMSG_OVERRUN {
			return false, errors.New("Linux network dump lost its exact request or native continuity")
		}
		if message.Header.Type == syscall.NLMSG_DONE {
			done = true
		}
	}
	return done, nil
}

// ParseNetlinkMessage permits a short trailing fragment. Neither a dump nor
// the subscribed event stream may turn that incomplete datagram into proof.
func linuxNetworkFraming(data []byte, messages []syscall.NetlinkMessage) error {
	if len(messages) == 0 {
		return errors.New("Linux network datagram omitted complete messages")
	}
	consumed := 0
	for _, message := range messages {
		aligned := (int(message.Header.Len) + 3) &^ 3
		if aligned < syscall.NLMSG_HDRLEN || aligned > len(data)-consumed {
			return errors.New("Linux network datagram contains incomplete aligned framing")
		}
		consumed += aligned
	}
	if consumed != len(data) {
		return errors.New("Linux network datagram contains trailing unframed bytes")
	}
	return nil
}

type linuxDumpBuffer [256 << 10]byte

// Each dump has exclusive use of its receive buffer. Validated datagrams are
// copied into the caller's result before this buffer returns to the pool.
var linuxDumpBuffers = sync.Pool{New: func() any { return new(linuxDumpBuffer) }}

func linuxReceiveRoute(ctx context.Context, file *os.File, port uint32, index int) (result []byte, failure error) {
	if ctx == nil || file == nil || port == 0 {
		return nil, errors.New("Linux network dump has no original bounded socket")
	}
	var once sync.Once
	var closeErr error
	joined := make(chan struct{})
	closeOriginal := func() { once.Do(func() { closeErr = file.Close(); close(joined) }) }
	stop := context.AfterFunc(ctx, closeOriginal)
	defer func() {
		if !stop() {
			<-joined
		}
		closeOriginal()
		failure = errors.Join(failure, closeErr, ctx.Err())
	}()
	raw, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	buffer := linuxDumpBuffers.Get().(*linuxDumpBuffer)
	used := 0
	defer func() {
		clear(buffer[:used])
		linuxDumpBuffers.Put(buffer)
	}()
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var size, flags int
		var sender syscall.Sockaddr
		var received error
		err = raw.Read(func(fd uintptr) bool {
			size, _, flags, sender, received = syscall.Recvmsg(int(fd), buffer[:], nil, syscall.MSG_DONTWAIT)
			used = max(used, min(size, len(buffer)))
			return received != syscall.EAGAIN && received != syscall.EWOULDBLOCK && received != syscall.EINTR
		})
		if err == nil {
			err = received
		}
		if err != nil {
			return nil, err
		}
		if size <= 0 || size > len(buffer) || len(result)+size > 4<<20 {
			return nil, errors.New("Linux network dump exceeds its bounded native inventory")
		}
		if index != 0 {
			return linuxLinkRecord(buffer[:size], flags, sender, port, index)
		}
		done, err := linuxDumpDatagram(buffer[:size], flags, sender, port)
		if err != nil {
			return nil, err
		}
		result = append(result, buffer[:size]...)
		if done {
			return result, nil
		}
	}
}

func linuxDump(ctx context.Context, request int, response uint16) ([]syscall.NetlinkMessage, error) {
	raw, err := linuxDumpRequest(ctx, request)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 4<<20 {
		return nil, errors.New("Linux network dump is empty or exceeds its bound")
	}
	messages, err := syscall.ParseNetlinkMessage(raw)
	if err != nil {
		return nil, err
	}
	done := false
	for _, message := range messages {
		if done || message.Header.Flags&0x10 != 0 {
			return nil, errors.New("Linux network dump is interrupted or has trailing records")
		}
		if message.Header.Type == syscall.NLMSG_DONE {
			if len(message.Data) != 0 && (len(message.Data) < 4 || int32(binary.LittleEndian.Uint32(message.Data)) != 0) {
				return nil, errors.New("Linux network dump ended with an incomplete native result")
			}
			done = true
			continue
		}
		if message.Header.Type != response {
			return nil, errors.New("Linux network dump returned an unrequested record")
		}
	}
	if !done {
		return nil, errors.New("Linux network dump has no complete ending")
	}
	if len(messages) == 1 {
		return nil, nil
	}
	// The final record is the validated terminator. Keep the independent
	// message slice from ParseNetlinkMessage without copying all headers.
	n := len(messages) - 1
	return messages[:n:n], nil
}

// A link or address identity needs only attributes 1 through 4. Walk
// every attribute, including unknown and empty ones, so a duplicate or
// malformed suffix still rejects the entire observation. The returned
// slices belong to this datagram only.
func linuxIdentityFields(raw []byte, strictPadding bool) (fields [5][]byte, err error) {
	// Netlink stores two flag bits above the type. Keep all four flag
	// combinations distinct, exactly as the original uint16 map did.
	var known [4][2]uint64
	var uncommon map[uint16]struct{}
	for len(raw) > 0 {
		if len(raw) < 4 {
			return fields, errors.New("Linux network attribute is truncated")
		}
		size := int(binary.LittleEndian.Uint16(raw))
		kind := binary.LittleEndian.Uint16(raw[2:])
		aligned := (size + 3) &^ 3
		if size < 4 || aligned > len(raw) {
			return fields, errors.New("Linux network attribute has invalid size")
		}
		if tag := kind & 0x3fff; tag < 128 {
			word := &known[kind>>14][tag/64]
			bit := uint64(1) << (tag % 64)
			if *word&bit != 0 {
				return fields, errors.New("duplicate Linux network attribute")
			}
			*word |= bit
		} else {
			if _, exists := uncommon[kind]; exists {
				return fields, errors.New("duplicate Linux network attribute")
			}
			if uncommon == nil {
				uncommon = make(map[uint16]struct{})
			}
			uncommon[kind] = struct{}{}
		}
		if strictPadding {
			for _, v := range raw[size:aligned] {
				if v != 0 {
					return fields, errors.New("native network attribute padding changed")
				}
			}
		}
		if kind < uint16(len(fields)) {
			fields[kind] = raw[4:size:size]
		}
		raw = raw[aligned:]
	}
	return fields, nil
}
