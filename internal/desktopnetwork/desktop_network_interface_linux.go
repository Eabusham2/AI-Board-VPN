//go:build linux

package desktopnetwork

import (
	"context"
	"errors"
	"net"
	"syscall"
)

func interfaceContextNative(ctx context.Context, index int) (*net.Interface, []net.Addr, error) {
	return linuxInterfaceContext(ctx, index, func(ctx context.Context, request int, response uint16) ([]syscall.NetlinkMessage, error) {
		if request != syscall.RTM_GETLINK || response != syscall.RTM_NEWLINK {
			return linuxDump(ctx, request, response)
		}
		data, err := linuxLinkByIndex(ctx, index)
		if err != nil {
			return nil, err
		}
		return []syscall.NetlinkMessage{{Data: data}}, nil
	})
}

func linuxInterfaceContext(ctx context.Context, index int, dump func(context.Context, int, uint16) ([]syscall.NetlinkMessage, error)) (*net.Interface, []net.Addr, error) {
	readLink := func() (*net.Interface, error) {
		rows, err := dump(ctx, syscall.RTM_GETLINK, syscall.RTM_NEWLINK)
		if err != nil {
			return nil, err
		}
		var current *net.Interface
		for _, row := range rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			link, hardware, err := linuxLinkIdentity(row.Data)
			if err != nil {
				return nil, err
			}
			if link.Index != uint32(index) {
				continue
			}
			if current != nil {
				return nil, errors.New("native interface inventory duplicated its index")
			}
			current = linuxOwnedInterface(link, hardware)
		}
		if current == nil {
			return nil, errors.New("original physical interface disappeared")
		}
		return current, ctx.Err()
	}
	current, err := readLink()
	if err != nil {
		return nil, nil, err
	}
	rows, err := dump(ctx, syscall.RTM_GETADDR, syscall.RTM_NEWADDR)
	if err != nil {
		return nil, nil, err
	}
	var addresses []net.Addr
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		linkIndex, prefix, err := linuxAddressIdentity(row.Data)
		if err != nil {
			return nil, nil, err
		}
		if linkIndex != uint32(index) {
			continue
		}
		// Keep the host IP, including the IPv4-mapped representation that
		// ParseCIDR returned, without a format/parse round trip.
		ip := prefix.Addr().As16()
		addresses = append(addresses, &net.IPNet{IP: ip[:], Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())})
	}
	after, err := readLink()
	if err != nil {
		return nil, nil, err
	}
	if !sameInterface(current, after) {
		return nil, nil, errors.New("interface changed while reading its addresses")
	}
	return current, addresses, ctx.Err()
}

func linuxNativeInterface(data []byte) (*net.Interface, error) {
	link, hardware, err := linuxLinkIdentity(data)
	if err != nil {
		return nil, err
	}
	return linuxOwnedInterface(link, hardware), nil
}
func linuxOwnedInterface(link linuxLinkValue, hardware []byte) *net.Interface {
	current := &net.Interface{Index: int(link.Index), Name: link.Name, MTU: link.MTU, HardwareAddr: append(net.HardwareAddr(nil), hardware...)}
	for _, flag := range []struct {
		native    uint32
		projected net.Flags
	}{
		{syscall.IFF_UP, net.FlagUp}, {syscall.IFF_RUNNING, net.FlagRunning}, {syscall.IFF_BROADCAST, net.FlagBroadcast},
		{syscall.IFF_LOOPBACK, net.FlagLoopback}, {syscall.IFF_POINTOPOINT, net.FlagPointToPoint}, {syscall.IFF_MULTICAST, net.FlagMulticast},
	} {
		if link.Flags&flag.native != 0 {
			current.Flags |= flag.projected
		}
	}
	return current
}

func interfacesContextNative(ctx context.Context) ([]net.Interface, error) {
	return linuxInterfacesContext(ctx, linuxDump)
}
func linuxInterfacesContext(ctx context.Context, dump func(context.Context, int, uint16) ([]syscall.NetlinkMessage, error)) ([]net.Interface, error) {
	rows, err := dump(ctx, syscall.RTM_GETLINK, syscall.RTM_NEWLINK)
	if err != nil {
		return nil, err
	}
	result := make([]net.Interface, 0, len(rows))
	seen := make(map[int]bool)
	for _, row := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		link, err := linuxNativeInterface(row.Data)
		if err != nil {
			return nil, err
		}
		if link.Index < 1 || seen[link.Index] {
			return nil, errors.New("native interface inventory duplicated its index")
		}
		seen[link.Index] = true
		result = append(result, *link)
	}
	return result, ctx.Err()
}
