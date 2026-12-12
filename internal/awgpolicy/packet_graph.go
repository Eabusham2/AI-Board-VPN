package awgpolicy

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
)

// EndpointEnvelope reads a compiled WG/AWG endpoint and its optional single
// authenticated Start Layer. It does not mutate captured configuration.
func EndpointEnvelope(endpoint, layer map[string]any) (PacketEnvelope, error) {
	bad := errors.New("packet envelope requires an exact WG/AWG peer and Start Layer")
	if endpoint == nil || endpoint["type"] != "wireguard" && endpoint["type"] != Type {
		return PacketEnvelope{}, bad
	}
	peers, ok := endpoint["peers"].([]any)
	if !ok || len(peers) != 1 {
		return PacketEnvelope{}, bad
	}
	peer, ok := peers[0].(map[string]any)
	if !ok {
		return PacketEnvelope{}, bad
	}
	address, ok := peer["address"].(string)
	if !ok {
		return PacketEnvelope{}, bad
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return PacketEnvelope{}, bad
	}
	var params map[string]string
	if endpoint["type"] == Type {
		raw, ok := endpoint["amnezia"].(map[string]any)
		if !ok {
			return PacketEnvelope{}, bad
		}
		params = map[string]string{}
		for k, v := range raw {
			s, ok := v.(string)
			if !ok {
				return PacketEnvelope{}, bad
			}
			params[k] = s
		}
	}
	layerBytes := 0
	if layer != nil {
		if endpoint["detour"] != layer["tag"] {
			return PacketEnvelope{}, bad
		}
		server, ok := layer["server"].(string)
		if !ok {
			return PacketEnvelope{}, bad
		}
		carrier, err := netip.ParseAddr(server)
		if err != nil || carrier.Zone() != "" || carrier.Is4In6() {
			return PacketEnvelope{}, bad
		}
		if layer["type"] == "routervpn-direct-aes" {
			n, err := CapturedDirectAESDatagramOverhead(layer)
			if err != nil {
				return PacketEnvelope{}, err
			}
			return Envelope(params, carrier.Is6(), n)
		}
		if layer["type"] != "shadowsocks" && layer["type"] != "routervpn-aes-xor" || layer["method"] != "2022-blake3-aes-256-gcm" {
			return PacketEnvelope{}, bad
		}
		password, ok := layer["password"].(string)
		if !ok {
			return PacketEnvelope{}, bad
		}
		keys := strings.Split(password, ":")
		if len(keys) > 64 {
			return PacketEnvelope{}, bad
		}
		for _, s := range keys {
			b, e := base64.StdEncoding.Strict().DecodeString(s)
			valid := e == nil && len(b) == 32
			clear(b)
			if !valid {
				return PacketEnvelope{}, bad
			}
		}
		addressBytes := 7
		if ip.Is6() {
			addressBytes = 19
		}
		layerBytes = max(43+addressBytes+16*(len(keys)-1), 51+addressBytes)
		ip = carrier
	}
	return Envelope(params, ip.Is6(), layerBytes)
}

// CapturedDirectAESDatagramOverhead bounds both directions. The pinned
// DTLS 1.3 writer uses a five-byte unified header (no CID), an inner type
// byte, zero extra padding and a 16-byte GCM tag. Only requests include the
// two-byte selector. Envelope adds the physical IPv4/IPv6 and UDP headers.
func CapturedDirectAESDatagramOverhead(layer map[string]any) (int, error) {
	bad := errors.New("invalid direct AES datagram carrier")
	seed, _ := layer["password"].(string)
	port, err := packetCarrierPort(layer["server_port"])
	host, _ := layer["server"].(string)
	peer, parseErr := netip.ParseAddr(host)
	if parseErr != nil || peer.Zone() != "" || peer.Is4In6() || !peer.IsGlobalUnicast() ||
		layer["type"] != "routervpn-direct-aes" || layer["method"] != "aes-256-gcm" ||
		err != nil || port < 1024 || len(seed) != 44 || len(layer) != 6 || layer["tag"] != "start-layer-aes" {
		return 0, bad
	}
	key, err := base64.StdEncoding.Strict().DecodeString(seed)
	defer clear(key)
	if err != nil || len(key) != 32 || [32]byte(key) == [32]byte{} || base64.StdEncoding.EncodeToString(key) != seed {
		return 0, bad
	}
	return 12 + 5 + 1 + 16 + 2, nil
}
