package mobilemultihop

import (
	"errors"
	"net/netip"
)

// TransportMeasurement is a single, process-local Speed Lab request. The node
// constructor input contains private material and must travel only over stdin.
type TransportMeasurement struct {
	Component    string `json:"component,omitempty"`
	EnrolledHost string `json:"enrolled_host"`
	Mode         string `json:"mode"`
	Phase        string `json:"phase"`
	Host         string `json:"host"`
	CA           string `json:"ca"`
	Nonce        string `json:"nonce"`
	Streams      int    `json:"streams"`
	Seconds      int    `json:"seconds"`
	Node         string `json:"node,omitempty"`
}

var ErrTransportMeasurement = errors.New("invalid private Speed Lab transport request")

// Only the private IPv4 node itself may serve this test. The controller
// supplies a fresh nonce and certificate from its independent LAN fixture.
// There is no arbitrary URL, trust override, listen address or host route.
func (m TransportMeasurement) Validate() error {
	ip, err := netip.ParseAddr(m.Host)
	peer, peerErr := netip.ParseAddr(m.EnrolledHost)
	if peerErr != nil || !peer.Is4() || !peer.IsGlobalUnicast() || peer.String() != m.EnrolledHost ||
		err != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != m.Host ||
		(m.Mode != "direct" && !NodeProfileMode(m.Mode)) ||
		(m.Component != "" && (!MAXMode(m.Mode) || (m.Component != "carrier" && m.Component != "middle"))) ||
		(m.Phase != "check" && m.Phase != "speed" && m.Phase != "stability") ||
		(m.Streams != 1 && m.Streams != 2 && m.Streams != 4 && m.Streams != 8) ||
		m.Seconds < 2 || m.Seconds > 12 {
		return ErrTransportMeasurement
	}
	if m.Phase != "check" {
		if len(m.Nonce) != 24 || len(m.CA) == 0 || len(m.CA) > 16384 {
			return ErrTransportMeasurement
		}
		for _, b := range m.Nonce {
			if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
				return ErrTransportMeasurement
			}
		}
	}
	return nil
}

// MeasurementUplink is registered only in the Mac app's one-shot command.
// Only the numerical physical destination changes, as on a LAN hairpin.
// The enrollment, TLS names, authentication, peers and all nested detours
// are compiled and checked in their original form.
const MeasurementUplink = "routervpn-speed-lab-uplink"

type MeasurementPlan struct {
	ProbeTag string
	Config   map[string]any
	Feedback LinuxLayerFeedback
	Physical []PhysicalEgress
	Root     string
}

func (m TransportMeasurement) MeasurementGraph(targetOS string) (*MeasurementPlan, error) {
	if targetOS != "darwin" || m.Validate() != nil {
		return nil, ErrTransportMeasurement
	}
	node, err := ParseNodeLaunchInput(m.Node)
	if err != nil {
		return nil, ErrTransportMeasurement
	}
	mode := m.Mode
	if mode == "direct" {
		mode = "wg"
	}
	cap, err := node.DesktopCapture()
	if err != nil || cap.Mode != mode || cap.FinalTag != "proxy" ||
		cap.SOCKSUtility || cap.I2PWeb || !cap.HomeLANAccess ||
		cap.KillSwitchPolicy != "off" || predecessorText(node.profile, "endpoint") != m.EnrolledHost ||
		(cap.StartLayer != "" && cap.StartLayer != "off") ||
		node.profile["multihop_enabled"] == true || node.profile["daita_enabled"] == true ||
		node.profile["jumbo_tun"] == true || len(cap.PhysicalRoots) == 0 || len(cap.PhysicalRoots) > 32 {
		return nil, ErrTransportMeasurement
	}
	cfg, err := node.DesktopLaunchGraph(targetOS)
	if err != nil {
		return nil, ErrTransportMeasurement
	}
	in, _ := cfg["inbounds"].([]any)
	route, _ := cfg["route"].(map[string]any)
	if len(in) != 1 || route["final"] != "proxy" || cfg["services"] != nil || cfg["experimental"] != nil {
		return nil, ErrTransportMeasurement
	}
	tun, _ := in[0].(map[string]any)
	if tun["type"] != "tun" || tun["tag"] != cap.TUNTag {
		return nil, ErrTransportMeasurement
	}
	plan := &MeasurementPlan{Config: cfg, Feedback: node.desktopPacketHints(linuxLayerFeedback(node.Config(), mode), 0), ProbeTag: "proxy"}
	// Optional adjacent controls address the actual carrier and wrapped
	// middle of the already authenticated MAX instance. Always start the
	// full node, including Rosenpass. No synthetic profile or open proxy.
	if m.Component != "" {
		if node.profile["auto_require_pq"] == true || len(cap.PhysicalRoots) != 1 || cap.PhysicalRoots[0].Tag != MAXOuterTag {
			return nil, ErrTransportMeasurement
		}
		switch m.Component {
		case "carrier":
			plan.ProbeTag = MAXOuterTag
		case "middle":
			plan.ProbeTag = MAXShadowsocksTag
		}
	}
	if len(cap.PhysicalRoots) == 1 {
		plan.Root = cap.PhysicalRoots[0].Tag
	}
	// Collect every physical edge from the authenticated graph. No ambient
	// resolution, right to use a saved profile, or caller-specified port.
	for _, root := range cap.PhysicalRoots {
		if root.DynamicSOCKSUDP || len(root.Destinations) == 0 ||
			(root.Family != "outbounds" && root.Family != "endpoints") || root.Tag == DesktopNodePhysicalTag {
			return nil, ErrTransportMeasurement
		}
		rows, _ := cfg[root.Family].([]any)
		found := false
		for _, row := range rows {
			v, ok := row.(map[string]any)
			if !ok || v["tag"] == DesktopNodePhysicalTag || v["type"] == MeasurementUplink {
				return nil, ErrTransportMeasurement
			}
			if v["tag"] != root.Tag {
				continue
			}
			if found || v["type"] != root.Type || predecessorText(v, "detour") != "" {
				return nil, ErrTransportMeasurement
			}
			found = true
			v["detour"] = DesktopNodePhysicalTag
		}
		if !found {
			return nil, ErrTransportMeasurement
		}
		for _, dst := range root.Destinations {
			if dst.Host != m.EnrolledHost || dst.Port < 1 || dst.Port > 65535 || dst.Port == 18086 || (dst.Network != "tcp" && dst.Network != "udp") {
				return nil, ErrTransportMeasurement
			}
			plan.Physical = append(plan.Physical, dst)
		}
	}
	rows, _ := cfg["outbounds"].([]any)
	cfg["outbounds"] = append(rows, map[string]any{"tag": DesktopNodePhysicalTag, "type": MeasurementUplink})
	delete(cfg, "inbounds")
	// Dial the verified final tag directly. No system interface, new listener,
	// routing, resolver bootstrap or system DNS mutation belongs to this run.
	delete(route, "rules")
	delete(route, "auto_detect_interface")
	return plan, nil
}
