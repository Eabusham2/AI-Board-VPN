package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"router-vpn/internal/common"
	"router-vpn/internal/enrollment"
)

var errDirectAESGrant = errors.New("direct AES requires the issued device's own authenticated listeners")

// The issuer copies the same receiver into the key file and the transport
// job. Reject a swapped but otherwise well-formed key before granting ports.
type directAESInbound struct {
	Type, Method, Password string
	Port                   int `json:"listen_port"`
}

func directAESReceiver(job enrollment.Job, port int) (directAESInbound, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(job.Files[job.Config])
	defer clear(raw)
	var config struct {
		Inbounds []directAESInbound `json:"inbounds"`
	}
	if err != nil || json.Unmarshal(raw, &config) != nil {
		return directAESInbound{}, errDirectAESGrant
	}
	var receiver directAESInbound
	for _, inbound := range config.Inbounds {
		if inbound.Type != "shadowsocks" {
			continue
		}
		if receiver.Type != "" || inbound.Port != port || inbound.Method != "2022-blake3-aes-256-gcm" ||
			!common.ValidDirectAESSeed(inbound.Password) {
			return directAESInbound{}, errDirectAESGrant
		}
		receiver = inbound
	}
	if receiver.Type == "" {
		return directAESInbound{}, errDirectAESGrant
	}
	return receiver, nil
}

// WG and AWG are shared listeners. Only the canonical server interface can
// grant a port outside the per-device allocation range, including AWG 585.
func directAESListenPort(path string) (int, error) {
	body, err := enrollmentRead(path, 1<<20)
	if err != nil {
		return 0, err
	}
	defer clear(body)
	var port int
	inInterface := false
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inInterface = line == "[Interface]"
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "ListenPort") {
			continue
		}
		if port != 0 || !inInterface {
			return 0, errDirectAESGrant
		}
		value = strings.TrimSpace(value)
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != value {
			return 0, errDirectAESGrant
		}
	}
	if port == 0 {
		return 0, errDirectAESGrant
	}
	return port, nil
}

// Build a transient supervisor projection. Neither compiled.json nor the
// issued bundle, access identity or public reservations are rewritten.
func (m *enrollmentManager) directAESProjection(c *enrollmentCompiled, record enrollmentRecord, granted map[[32]byte]bool) (string, error) {
	a := record.Access
	if !a.Enabled || a.Revoked || record.Retired {
		return "", nil
	}
	if c.ID != a.ID || c.Token != a.Token || c.BundleSHA256 != record.BundleSHA256 ||
		!slices.Equal(a.Ports, c.Ports) || !reflect.DeepEqual(a.Peers, c.Peers) {
		return "", errDirectAESGrant
	}
	ports := map[string][]int{"tcp": {}, "udp": {}}
	for _, pair := range [][2]string{{"wireguard", "wg0"}, {"awg2", "awg0"}} {
		if !slices.ContainsFunc(a.Peers, func(p enrollment.Peer) bool { return p.Interface == pair[1] }) {
			return "", errDirectAESGrant
		}
		port, err := directAESListenPort(filepath.Join(m.base, "config", pair[0], pair[1]+".conf"))
		if err != nil || slices.Contains(ports["udp"], port) {
			return "", errDirectAESGrant
		}
		ports["udp"] = append(ports["udp"], port)
	}
	var start *enrollment.Job
	for i := range c.Families["aux"] {
		job := &c.Families["aux"][i]
		if job.Engine != "start-layer" {
			continue
		}
		if start != nil || job.ID != "start-layer" || len(job.Files) != 1 {
			return "", errDirectAESGrant
		}
		start = job
	}
	if start == nil || start.Options.ListenPort == start.Options.TargetPort ||
		slices.Contains(ports["udp"], start.Options.ListenPort) || slices.Contains(ports["udp"], start.Options.TargetPort) {
		return "", errDirectAESGrant
	}
	for _, network := range []string{"tcp", "udp"} {
		listener := enrollment.Port{Network: network, Bind: "::", Port: start.Options.ListenPort}
		if !slices.Contains(start.Ports, listener) || !slices.Contains(a.Ports, listener) {
			return "", errDirectAESGrant
		}
	}
	// Never grant a private controller, the SS listener itself, an OverTLS
	// virtual host, a wrapped-QUIC port or a MAX plugin backend.
	var receiver directAESInbound
	for _, source := range [][3]string{
		{"sing-box", "transports", "sing-box"}, {"xray", "transports", "xray"},
		{"naive", "https", "caddy"}, {"ss-v2ray", "ordinary", "ssserver"},
		{"rosenpass", "pq", "rosenpass"},
	} {
		found := false
		for _, job := range c.Families[source[0]] {
			if job.ID != source[1] {
				continue
			}
			if found || job.Engine != source[2] {
				return "", errDirectAESGrant
			}
			found = true
			var naive int
			if job.Engine == "sing-box" {
				var err error
				receiver, err = directAESReceiver(job, start.Options.TargetPort)
				if err != nil {
					return "", err
				}
				for _, network := range []string{"tcp", "udp"} {
					ss := enrollment.Port{Network: network, Bind: "::", Port: start.Options.TargetPort}
					if !slices.Contains(job.Ports, ss) || !slices.Contains(a.Ports, ss) {
						return "", errDirectAESGrant
					}
				}
			}
			if job.Engine == "caddy" {
				body, err := base64.StdEncoding.Strict().DecodeString(job.Files[job.Config])
				site := enrollmentNaiveSite.FindSubmatch(body)
				if err != nil || site == nil {
					return "", errDirectAESGrant
				}
				naive, _ = strconv.Atoi(string(site[1]))
			}
			before := len(ports["tcp"]) + len(ports["udp"])
			for _, p := range job.Ports {
				if p.Bind != "::" || p.Port == start.Options.TargetPort {
					continue
				}
				switch job.Engine {
				case "sing-box", "rosenpass":
					if p.Network != "udp" {
						continue
					}
				case "xray", "ssserver":
					if p.Network != "tcp" {
						continue
					}
				case "caddy":
					if p.Port != naive {
						continue
					}
				}
				if p.Network != "tcp" && p.Network != "udp" || p.Port < 30000 || p.Port > 31999 || p.Port == start.Options.ListenPort ||
					!slices.Contains(a.Ports, p) || slices.Contains(ports[p.Network], p.Port) {
					return "", errDirectAESGrant
				}
				ports[p.Network] = append(ports[p.Network], p.Port)
			}
			expected := 1
			switch job.Engine {
			case "xray":
				expected = 3
			case "caddy":
				expected = 2
			}
			if len(ports["tcp"])+len(ports["udp"])-before != expected {
				return "", errDirectAESGrant
			}
		}
		if !found {
			return "", errDirectAESGrant
		}
	}
	if len(ports["tcp"]) != 5 || len(ports["udp"]) != 5 {
		return "", errDirectAESGrant
	}
	body, err := base64.StdEncoding.Strict().DecodeString(start.Files[start.Config])
	var config struct {
		Inbounds json.RawMessage `json:"inbounds"`
		UDP      []int           `json:"direct_aes_udp_ports"`
		TCP      []int           `json:"direct_aes_tcp_ports"`
	}
	var inbounds []directAESInbound
	if err != nil || json.Unmarshal(body, &config) != nil || json.Unmarshal(config.Inbounds, &inbounds) != nil ||
		len(inbounds) != 1 || inbounds[0] != receiver {
		return "", errDirectAESGrant
	}
	if granted != nil {
		seed := sha256.Sum256([]byte(receiver.Password))
		if granted[seed] {
			return "", errDirectAESGrant
		}
		granted[seed] = true
	}
	config.UDP, config.TCP = ports["udp"], ports["tcp"]
	data, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	start.Files = map[string]string{start.Config: base64.StdEncoding.EncodeToString(data)}
	start.SourceSHA256 = enrollment.DigestJob(*start)
	return start.SourceSHA256, nil
}

// A supervisor rejects changed native bytes at an unchanged revision. Advance
// only its private aux generation, including in an in-flight TLS journal.
func (m *enrollmentManager) recordDirectAESGrant(record *enrollmentRecord, c *enrollmentCompiled, granted map[[32]byte]bool) error {
	digest, err := m.directAESProjection(c, *record, granted)
	if err != nil {
		return err
	}
	if digest == "" || digest == record.DirectAESGrantSHA256 {
		return nil
	}
	current := record.NativeRevisions["aux"]
	if current >= ^uint64(0)-record.Access.Revision {
		return errors.New("native aux enrollment revision overflow")
	}
	record.NativeRevisions = copyEnrollmentRevisions(record.NativeRevisions)
	record.NativeRevisions["aux"] = current + 1
	if record.TLSRefreshSHA256 != "" {
		record.TLSRefreshRevisions = copyEnrollmentRevisions(record.TLSRefreshRevisions)
		record.TLSRefreshRevisions["aux"] = current + 1
	}
	record.DirectAESGrantSHA256 = digest
	return nil
}

func (m *enrollmentManager) projectDirectAESGrant(record enrollmentRecord, c *enrollmentCompiled) error {
	digest, err := m.directAESProjection(c, record, nil)
	if err != nil {
		return err
	}
	if record.Access.Enabled && digest != record.DirectAESGrantSHA256 {
		return errDirectAESGrant
	}
	return nil
}
