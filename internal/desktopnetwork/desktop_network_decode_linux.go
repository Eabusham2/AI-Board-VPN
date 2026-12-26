//go:build linux

package desktopnetwork

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
)

// These decoded values contain observation only. Keeping the pure parser apart
// from native event subscriptions lets no-TUN helpers share exact validation
// without importing tracker, receipt, or mutation authority.
type linuxLinkValue struct {
	Index    uint32
	Name     string
	MTU      int
	Flags    uint32
	Hardware string
}
type linuxAddressValue struct {
	Index  uint32
	Prefix string
}

// Decode once. Only the event observer needs the printable hardware
// address. The physical-path reader keeps the original bytes instead.
func linuxLinkIdentity(body []byte) (linuxLinkValue, []byte, error) {
	if len(body) < 16 {
		return linuxLinkValue{}, nil, errors.New("Linux link notification is incomplete")
	}
	attrs, err := linuxIdentityFields(body[16:], false)
	if err != nil {
		return linuxLinkValue{}, nil, err
	}
	name := attrs[3]
	if len(name) < 2 || name[len(name)-1] != 0 || len(attrs[4]) != 4 {
		return linuxLinkValue{}, nil, errors.New("Linux link notification lost its name or MTU")
	}
	for _, b := range name[:len(name)-1] {
		if b == 0 {
			return linuxLinkValue{}, nil, errors.New("Linux link name is not canonical")
		}
	}
	return linuxLinkValue{Index: binary.LittleEndian.Uint32(body[4:]), Name: string(name[:len(name)-1]), MTU: int(binary.LittleEndian.Uint32(attrs[4])), Flags: binary.LittleEndian.Uint32(body[8:])}, attrs[1], nil
}

func decodeLinuxLink(body []byte) (linuxLinkValue, error) {
	link, hardware, err := linuxLinkIdentity(body)
	if err != nil {
		return linuxLinkValue{}, err
	}
	link.Hardware = net.HardwareAddr(hardware).String()
	return link, nil
}

func linuxAddressIdentity(body []byte) (uint32, netip.Prefix, error) {
	if len(body) < 8 {
		return 0, netip.Prefix{}, errors.New("Linux address notification is incomplete")
	}
	attrs, err := linuxIdentityFields(body[8:], false)
	if err != nil {
		return 0, netip.Prefix{}, err
	}
	address := attrs[2]
	if address == nil {
		address = attrs[1]
	}
	ip, ok := netip.AddrFromSlice(address)
	if !ok || body[0] != syscall.AF_INET && body[0] != syscall.AF_INET6 || ip.Is4() != (body[0] == syscall.AF_INET) || int(body[1]) > ip.BitLen() {
		return 0, netip.Prefix{}, errors.New("Linux address notification changed its family or prefix")
	}
	return binary.LittleEndian.Uint32(body[4:]), netip.PrefixFrom(ip, int(body[1])), nil
}

func decodeLinuxAddress(body []byte) (linuxAddressValue, error) {
	index, prefix, err := linuxAddressIdentity(body)
	if err != nil {
		return linuxAddressValue{}, err
	}
	return linuxAddressValue{Index: index, Prefix: prefix.String()}, nil
}
