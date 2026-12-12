package common

import (
	"encoding/base64"
	"fmt"
)

const CustomTransportMaximum = 8

// These values are also projected into the native graph compiler. The saved
// preference, native adapter and cipher identifier are distinct contracts.
const (
	StartLayerDirectAES256GCM = "direct-aes-256-gcm"
	DirectAESOutbound         = "routervpn-direct-aes"
	DirectAESMethod           = "aes-256-gcm"
)

// A direct connector takes one issued seed. An SS2022 identity chain cannot
// be truncated or interpreted as an equivalent device credential.
func ValidDirectAESSeed(value any) bool {
	text, ok := value.(string)
	if !ok || len(text) != base64.StdEncoding.EncodedLen(32) {
		return false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(text)
	defer clear(key)
	return err == nil && len(key) == 32 && [32]byte(key) != [32]byte{} && base64.StdEncoding.EncodeToString(key) == text
}

// CustomTransportMode names a complete native protocol unit. Properties such
// as REALITY, TLS, PQ and Salamander keep their protocol-defined positions.
func CustomTransportMode(mode string) bool {
	switch mode {
	case "wg", "awg2-fast", "awg2-strong", "wg-pq", "awg2-pq", "shadowsocks", "hysteria2", "reality-vision", "reality-pq-vision", "reality-xhttp", "naive-h2", "naive-h3", "ss-v2ray", "split", "max", "max-quic-wg", "max-quic-awg", "max-tls-wg", "max-tls-awg":
		return true
	}
	return false
}

// ValidateCustomTransports never sorts or deduplicates. Empty means that the
// ordered compiler is off; callers starting CUSTOM additionally require a unit.
func ValidateCustomTransports(units []string) error {
	if len(units) > CustomTransportMaximum {
		return fmt.Errorf("ordered CUSTOM supports at most %d complete transports", CustomTransportMaximum)
	}
	for position, unit := range units {
		if !CustomTransportMode(unit) {
			return fmt.Errorf("CUSTOM transport %d is not a supported complete native protocol", position+1)
		}
	}
	return nil
}

// RouterStartLayerPort preserves legacy captures without sharing a new enrollment listener.
func RouterStartLayerPort(value int) int {
	if value == 0 {
		return 8389
	}
	return value
}
