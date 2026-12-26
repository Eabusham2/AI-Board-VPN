//go:build linux

package desktopnetwork

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
)

func linkRecordAttr(body []byte, kind uint16, value ...byte) []byte {
	var h [4]byte
	binary.LittleEndian.PutUint16(h[:], uint16(len(value)+4))
	binary.LittleEndian.PutUint16(h[2:], kind)
	body = append(append(body, h[:]...), value...)
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	return body
}
func linkRecordBody(index uint32) []byte {
	body := make([]byte, 16)
	binary.LittleEndian.PutUint32(body[4:], index)
	binary.LittleEndian.PutUint32(body[8:], syscall.IFF_UP|syscall.IFF_RUNNING)
	body = linkRecordAttr(body, 3, 'w', 'a', 'n', 0)
	body = linkRecordAttr(body, 4, 0xdc, 5, 0, 0)
	body = linkRecordAttr(body, 1, 2, 4, 6, 8, 10, 12)
	return body
}
func TestRouterVPNLinuxIdentityAttributes(t *testing.T) {
	raw := linkRecordBody(9)
	for i := uint16(5); i < 88; i++ {
		raw = linkRecordAttr(raw, i)
	}
	for _, a := range []uint16{0, 129, 0x4003, 0x8003, 65535} {
		raw = linkRecordAttr(raw, a)
	}
	if link, e := decodeLinuxLink(raw); e != nil || link.Name != "wan" || link.Index != 9 || link.MTU != 1500 || link.Hardware != "02:04:06:08:0a:0c" {
		t.Fatal("link metadata", link, e)
	}
	for _, tag := range []uint16{0, 1, 3, 4, 5, 63, 64, 87, 129, 0x4003, 0x8003, 65535} {
		if _, e := decodeLinuxLink(linkRecordAttr(bytes.Clone(raw), tag)); e == nil {
			t.Fatal("accepted duplicate attribute", tag)
		}
	}
	for _, b := range [][]byte{raw[:15], raw[:len(raw)-1], append(bytes.Clone(raw), 0, 0, 0, 0), append(bytes.Clone(raw), 6, 0, 122, 0, 9, 1)} {
		if _, e := decodeLinuxLink(b); e == nil {
			t.Fatal("accepted malformed link")
		}
	}
	current, e := linuxNativeInterface(raw)
	if e != nil {
		t.Fatal(e)
	}
	clear(raw)
	if current.Index != 9 || current.Name != "wan" || current.MTU != 1500 || current.HardwareAddr.String() != "02:04:06:08:0a:0c" || current.Flags != net.FlagUp|net.FlagRunning {
		t.Fatal("retained borrowed data", current)
	}
}

func TestRouterVPNLinuxIdentityCrossCheck(t *testing.T) {
	for _, scenario := range []string{"address", "duplicate", "replaced", "cancel", "other-malformed", "missing", "ipv6", "local"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			calls := 0
			dump := func(_ context.Context, op int, expected uint16) ([]syscall.NetlinkMessage, error) {
				calls++
				if calls == 2 {
					if op != syscall.RTM_GETADDR || expected != syscall.RTM_NEWADDR {
						t.Fatal("missing middle observation")
					}
					b := []byte{syscall.AF_INET, 24, 0, 0, 7, 0, 0, 0}
					if scenario == "ipv6" {
						b[0], b[1] = syscall.AF_INET6, 64
						b = linkRecordAttr(b, 1, net.ParseIP("2001:db8::77").To16()...)
					} else {
						b = linkRecordAttr(b, 1, 192, 0, 2, 7)
						if scenario == "local" {
							b = linkRecordAttr(b, 2, 192, 0, 2, 19)
						}
					}
					return []syscall.NetlinkMessage{{Data: b}}, nil
				}
				if op != syscall.RTM_GETLINK || expected != syscall.RTM_NEWLINK {
					t.Fatal("missing link observation")
				}
				r := []syscall.NetlinkMessage{{Data: linkRecordBody(7)}}
				if calls == 3 {
					switch scenario {
					case "duplicate":
						r = append(r, r[0])
					case "replaced":
						r[0].Data[28] ^= 1
					case "cancel":
						stop()
					case "other-malformed":
						r = append(r, syscall.NetlinkMessage{Data: linkRecordBody(8)[:18]})
					case "missing":
						r = nil
					}
				}
				return r, nil
			}
			link, addr, e := linuxInterfaceContext(ctx, 7, dump)
			if calls != 3 {
				t.Fatalf("a fresh second identity was required, got %d reads", calls)
			}
			want := map[string]string{"address": "192.0.2.7/24", "local": "192.0.2.19/24", "ipv6": "2001:db8::77/64"}[scenario]
			if want != "" {
				if e != nil || link == nil || len(addr) != 1 || addr[0].String() != want {
					t.Fatal("host address changed", link, addr, e)
				}
				return
			}
			if e == nil || link != nil || addr != nil || scenario == "cancel" && !errors.Is(e, context.Canceled) {
				t.Fatal("accepted invalid observation", link, addr, e)
			}
		})
	}
}

func TestRouterVPNLinuxIdentitySingleDecode(t *testing.T) {
	raw := linkRecordBody(11)
	for tag := uint16(6); tag <= 65; tag++ {
		raw = linkRecordAttr(raw, tag, 1, 2, 3, 4)
	}
	n := testing.AllocsPerRun(25, func() {
		v, err := linuxNativeInterface(raw)
		if err != nil || v.MTU != 1500 {
			t.Fatal(v, err)
		}
	})
	// Only the returned interface and its owned name and address need
	// storage. Do not allocate per-attribute maps on the polling path.
	if n > 6 {
		t.Fatalf("link identity allocated %.0f objects per observation", n)
	}
}

func TestRouterVPNLinuxIdentityStrictPadding(t *testing.T) {
	body := linkRecordAttr(nil, 3, 't', '1', 0)
	if _, err := linuxIdentityFields(body, true); err != nil {
		t.Fatal(err)
	}
	body[len(body)-1] = 1
	if _, err := linuxIdentityFields(body, true); err == nil {
		t.Fatal("invalid native interface padding accepted")
	}
	if _, err := linuxIdentityFields(body, false); err != nil {
		t.Fatal("changed kernel observation contract", err)
	}
	if _, err := linuxIdentityFields(append(append([]byte(nil), body...), body...), false); err == nil {
		t.Fatal("duplicate non-strict attribute accepted")
	}
}
func TestRouterVPNLinuxIdentityAddressRules(t *testing.T) {
	v4 := linkRecordAttr([]byte{syscall.AF_INET, 24, 0, 0, 1, 0, 0, 0}, 1, 192, 0, 2, 7)
	v, err := decodeLinuxAddress(v4)
	if err != nil || v.Prefix != "192.0.2.7/24" || v.Index != 1 {
		t.Fatal("changed native address", v, err)
	}
	for _, bad := range [][]byte{v4[:7], v4[:8], linkRecordAttr(bytes.Clone(v4), 2), linkRecordAttr(bytes.Clone(v4), 2, 1, 2, 3), linkRecordAttr(bytes.Clone(v4), 1, 1, 2, 3, 4), append([]byte{syscall.AF_INET6}, v4[1:]...), append([]byte{syscall.AF_INET, 33}, v4[2:]...)} {
		if _, err := decodeLinuxAddress(bad); err == nil {
			t.Fatal("accepted malformed link address")
		}
	}
}
