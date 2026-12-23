//go:build linux && !android && (arm64 || amd64)

package mobiletor

import (
	"encoding/binary"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Linux may return several original UDP datagrams in one receive record.
// Keep segment metadata in the same quarantine as the payload, never on a
// DNS socket or an adapter that could switch back to plain ReadFrom.
type desktopUDPGRO struct {
	control [desktopKernelReadWidth][128]byte
	stride  [desktopKernelReadWidth]int
	offset  int
	scalar  bool
}

func (r *desktopFixedReader) enableGRO() {
	_ = r.raw.Control(func(fd uintptr) {
		enabled, err := unix.GetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO)
		if err != nil {
			return
		}
		if enabled != 0 || unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) == nil {
			r.gro = new(desktopUDPGRO)
		}
	})
}

func (g *desktopUDPGRO) parse(i int, m *desktopFixedMessage) error {
	n := int(m.size)
	if m.header.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || m.header.Controllen > uint64(len(g.control[i])) {
		return os.ErrInvalid
	}
	segment := 0
	control := g.control[i][:m.header.Controllen]
	for len(control) > 0 {
		if len(control) < unix.CmsgLen(0) {
			return os.ErrInvalid
		}
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(control)
		if err != nil {
			return err
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO {
			if segment != 0 || len(data) != 4 {
				return os.ErrInvalid
			}
			segment = int(binary.NativeEndian.Uint32(data))
			if segment <= 0 || segment > n {
				return os.ErrInvalid
			}
		}
		control = rest
	}
	g.stride[i] = segment
	return nil
}

func (r *desktopFixedReader) checkReadDeadline(s *desktopSocket) error {
	s.mu.Lock()
	deadline := s.readUntil
	s.mu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// A whole kernel record has one source. Discard foreign records whole.
// For an admitted peer consume at most one datagram, including a short
// last segment or an empty standalone datagram. The caller clears data.
func (r *desktopFixedReader) take() (netip.AddrPort, []byte) {
	i := r.head
	source := r.sender()
	data := r.record(i)[:r.frames[i].size]
	if g := r.gro; g != nil {
		data = data[g.offset:]
		if stride := g.stride[i]; source == r.peer && stride > 0 && len(data) > stride {
			g.offset += stride
			return source, data[:stride:stride]
		}
		g.offset = 0
	}
	clear(r.names[i][:])
	r.head++
	return source, data[:len(data):len(data)]
}
