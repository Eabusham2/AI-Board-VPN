//go:build linux

package mobiletor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These are captured native policy inputs. They cannot supply an account, UID,
// rule, executable, or pre-existing firewall permission to the guardian.
type DesktopLinuxSocketInterface struct {
	Name    string
	Index   uint32
	Address netip.Addr
}

type DesktopLinuxSocketDestination struct {
	Network string
	Address netip.AddrPort
}

type DesktopLinuxSocketOptions struct {
	// Local tuning only. This must never change a guardian request or grant.
	NativeQUICSocket   bool           `json:"-"`
	NativePacketTunnel bool           `json:"-"`
	PeerOnlyBuffer     bool           `json:"-"`
	PhysicalBatchPeer  netip.AddrPort `json:"-"`
	ProxyBatchPeer     netip.AddrPort `json:"-"`
	PressurePeer       netip.AddrPort `json:"-"`
	BurstDataPeer      netip.AddrPort `json:"-"`
	AWGStrongUDP       bool           `json:"-"`
	AWGFastUDP         bool           `json:"-"`
	PeakDirectUDP      bool           `json:"-"`
	AWGPQPressure      bool           `json:"-"`
	NaiveH3UDP         bool           `json:"-"`
	PQWireGuardUDP     bool           `json:"-"`
	UnwrappedTunnelUDP bool           `json:"-"`
	BufferTunnelUDP    bool           `json:"-"`
	// Only a Node-scoped original owner may select a nonblocking host baseline.
	HostProtectionOff   bool   `json:",omitempty"`
	AppGrantKey         string `json:",omitempty"`
	Interfaces          []DesktopLinuxSocketInterface
	PrivateDestinations []DesktopLinuxSocketDestination
	LANPrefixes         []netip.Prefix
}

type desktopLinuxAppGrantKey struct{}

func WithDesktopLinuxAppGrantKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, desktopLinuxAppGrantKey{}, key)
}

func DesktopLinuxAppGrantKey(ctx context.Context) string {
	key, _ := ctx.Value(desktopLinuxAppGrantKey{}).(string)
	return key
}

var desktopLinuxInterfaceName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)

func (o DesktopLinuxSocketOptions) validate() error {
	if o.AppGrantKey != "" && !desktopSocketHex(o.AppGrantKey, 64) || len(o.Interfaces) < 1 || len(o.Interfaces) > 2 || len(o.PrivateDestinations) > 64 || len(o.LANPrefixes) > 32 {
		return errors.New("Linux physical policy has an invalid captured bound")
	}
	families := make(map[bool]bool)
	for _, v := range o.Interfaces {
		if !desktopLinuxInterfaceName.MatchString(v.Name) || v.Index == 0 || !v.Address.IsValid() || v.Address.IsUnspecified() || v.Address.IsMulticast() || v.Address.Is4In6() || v.Address.Zone() != "" || families[v.Address.Is4()] {
			return errors.New("Linux physical policy has an invalid or duplicate interface family")
		}
		families[v.Address.Is4()] = true
		if err := desktopLinuxCheckInterface(v); err != nil {
			return err
		}
	}
	for _, v := range o.PrivateDestinations {
		if v.Network != "tcp" && v.Network != "udp" || !v.Address.IsValid() || v.Address.Port() == 0 || v.Address.Addr().IsUnspecified() || v.Address.Addr().IsMulticast() || v.Address.Addr().Is4In6() || v.Address.Addr().Zone() != "" {
			return errors.New("Linux physical private destination is not an exact TCP/UDP tuple")
		}
	}
	for _, v := range o.LANPrefixes {
		contained := false
		for _, text := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"} {
			allowed := netip.MustParsePrefix(text)
			if v.IsValid() && allowed.Contains(v.Addr()) && v.Bits() >= allowed.Bits() {
				contained = true
			}
		}
		if !v.IsValid() || v != v.Masked() || v.Addr().Is4In6() || !contained {
			return errors.New("Linux physical LAN allowance must be a captured private prefix")
		}
	}
	return nil
}

func desktopLinuxCheckInterface(v DesktopLinuxSocketInterface) error {
	i, err := net.InterfaceByIndex(int(v.Index))
	if err != nil || i.Name != v.Name || i.Flags&net.FlagUp == 0 {
		return errors.New("Linux physical interface changed its captured identity")
	}
	addresses, err := i.Addrs()
	if err != nil {
		return err
	}
	for _, a := range addresses {
		prefix, parseErr := netip.ParsePrefix(a.String())
		if parseErr == nil && prefix.Addr() == v.Address {
			return nil
		}
	}
	return errors.New("Linux physical interface lost its captured address")
}

func (o DesktopLinuxSocketOptions) permits(network string, remote netip.AddrPort) bool {
	if network != "tcp" && network != "udp" || !remote.IsValid() || remote.Port() == 0 || remote.Addr().IsUnspecified() || remote.Addr().IsMulticast() || remote.Addr().Is4In6() || remote.Addr().Zone() != "" {
		return false
	}
	for _, exact := range o.PrivateDestinations {
		if exact.Network == network && exact.Address == remote {
			return true
		}
	}
	for _, prefix := range o.LANPrefixes {
		if prefix.Contains(remote.Addr()) {
			return true
		}
	}
	return desktopPublicSocketAddress(remote.Addr())
}

func (o DesktopLinuxSocketOptions) binding(owner DesktopSocketKernelOwner, remote netip.AddrPort) (DesktopSocketBinding, error) {
	for _, v := range o.Interfaces {
		if v.Address.Is4() == remote.Addr().Is4() {
			if err := desktopLinuxCheckInterface(v); err != nil {
				return DesktopSocketBinding{}, err
			}
			return DesktopSocketBinding{Owner: owner, InterfaceName: v.Name, InterfaceIndex: v.Index, LocalAddress: v.Address}, nil
		}
	}
	return DesktopSocketBinding{}, errors.New("Linux physical source has no captured address for this family")
}

// DesktopLinuxSocketPolicy is usable only with the independently running root
// guardian. Each physical socket is created by an otherwise empty child under
// a dedicated locked account and transferred without changing kernel identity.
type DesktopLinuxSocketPolicy struct {
	capture  DesktopSocketCapture
	options  DesktopLinuxSocketOptions
	owner    DesktopSocketKernelOwner
	uid      uint32
	account  string
	nft      *desktopLinuxNFT
	channel  *net.UnixConn
	command  *exec.Cmd
	mu       sync.Mutex
	sequence uint64
	creators desktopLinuxCreateQueue
	// socketActivity is monotonic under mu. Empty sets after an earlier socket
	// retires cannot turn an already used source into a fresh preparation.
	offSockets           map[string]*desktopLinuxOffDescriptor // Returned original descriptors, under mu.
	offDescriptorFailure error
	socketActivity       bool
	closeAcknowledged    atomic.Bool
	current              atomic.Bool
	observed             atomic.Int64
	closing              atomic.Bool
	joined               chan struct{}
	monitorDone          chan struct{}
	monitorStop          chan struct{}
	joinErr              error
	parentStop           func() bool
	nativeGuardian       *desktopLinuxGuardianProcess
	protectionRetention  *desktopLinuxRetainedProtection // One native retention for this exact source, under mu.
}

var _ DesktopSocketPolicy = (*DesktopLinuxSocketPolicy)(nil)
var _ DesktopSocketSource = (*DesktopLinuxSocketPolicy)(nil)

func NewDesktopLinuxSocketPolicy(ctx context.Context, capture DesktopSocketCapture, options DesktopLinuxSocketOptions) (*DesktopLinuxSocketPolicy, error) {
	return newDesktopLinuxSocketPolicy(ctx, capture, options, false)
}

// NewDesktopLinuxNodeSocketPolicy binds only the per-session Node baseline.
// It cannot adopt the fixed Tor/global table, another session, or an arbitrary
// name supplied by configuration. The original parent must create this exact
// deny baseline before the guardian receives any private socket work.
func NewDesktopLinuxNodeSocketPolicy(ctx context.Context, capture DesktopSocketCapture, options DesktopLinuxSocketOptions) (*DesktopLinuxSocketPolicy, error) {
	return newDesktopLinuxSocketPolicy(ctx, capture, options, true)
}

func newDesktopLinuxSocketPolicy(ctx context.Context, capture DesktopSocketCapture, options DesktopLinuxSocketOptions, node bool) (*DesktopLinuxSocketPolicy, error) {
	if ctx == nil || ctx.Err() != nil || !capture.valid() || os.Geteuid() != 0 || options.validate() != nil || options.HostProtectionOff && !node {
		return nil, errors.New("Linux owned physical sockets require captured policy and the privileged native host")
	}
	channel, child, err := desktopLinuxSocketPair()
	if err != nil {
		return nil, err
	}
	command := exec.Command("/proc/self/exe", "routervpn-owned-socket-helper", "guardian")
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "GORACE=atexit_sleep_ms=0"}
	command.Stderr = os.Stderr
	command.ExtraFiles = []*os.File{child}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	clonePIDFD := -1
	if node {
		command.SysProcAttr.PidFD = &clonePIDFD
	}
	if err := command.Start(); err != nil {
		channel.Close()
		child.Close()
		return nil, err
	}
	child.Close()
	p := &DesktopLinuxSocketPolicy{capture: capture, options: options, channel: channel, command: command, joined: make(chan struct{}), monitorDone: make(chan struct{}), monitorStop: make(chan struct{})}
	if node {
		p.nativeGuardian = desktopLinuxNewGuardianProcess(clonePIDFD)
	}
	go func() { p.joinErr = command.Wait(); p.current.Store(false); close(p.joined) }()
	request := desktopLinuxRequest{Operation: "prepare", Capture: capture, Options: options, NodeScoped: node}
	reply, file, err := p.call(ctx, request, nil, false)
	if node {
		p.nativeGuardian.directory = file // Keep even a partial received owner.
		if file == nil || clonePIDFD < 0 {
			err = errors.Join(err, errors.New("Linux Node guardian omitted its original task or clone-created pidfd"))
		}
	} else if file != nil {
		file.Close()
		err = errors.New("Linux guardian prepare unexpectedly transferred a descriptor")
	}
	if err != nil || reply.UID == 0 || reply.Account == "" || !reply.Owner.valid() || reply.Owner.Kind != "unix-isolated-uid" || reply.Owner.ProcessID != uint32(command.Process.Pid) || reply.Capture != capture || reply.NFT == nil {
		channel.Close()
		close(p.monitorDone)
		return p, errors.Join(err, errors.New("Linux physical guardian did not establish its independent identity"))
	}
	p.owner, p.uid, p.account, p.nft = reply.Owner, reply.UID, reply.Account, reply.NFT
	readback, cancelReadback := context.WithTimeout(ctx, 2*time.Second)
	defer cancelReadback()
	if p.nft.Capture != capture || p.nft.TableName != desktopLinuxNFTForCapture(capture, node).TableName || p.nft.UID != p.uid || desktopLinuxVerifyAccount(p.account, p.uid) != nil || p.nft.verify(readback, true) != nil {
		channel.Close()
		close(p.monitorDone)
		return p, errors.New("Linux physical identity/firewall independent readback failed")
	}
	if node {
		if err := p.nativeGuardian.capture(ctx, command.Process.Pid); err != nil {
			channel.Close()
			close(p.monitorDone)
			return p, err
		}
	}
	p.current.Store(true)
	p.observed.Store(time.Now().UnixMilli())
	p.parentStop = context.AfterFunc(ctx, p.Cancel)
	go p.monitor()
	return p, nil
}

func (p *DesktopLinuxSocketPolicy) Owner() (DesktopSocketKernelOwner, error) {
	if p == nil || !p.Current(p.capture, p.owner) {
		return DesktopSocketKernelOwner{}, net.ErrClosed
	}
	return p.owner, nil
}

func (p *DesktopLinuxSocketPolicy) Current(c DesktopSocketCapture, o DesktopSocketKernelOwner) bool {
	if p == nil || c != p.capture || o != p.owner || !p.current.Load() || p.closing.Load() {
		return false
	}
	observed, now := p.observed.Load(), time.Now().UnixMilli()
	return observed > 0 && observed <= now && now-observed <= DesktopSocketReadbackAge.Milliseconds()
}

func (p *DesktopLinuxSocketPolicy) Select(ctx context.Context, c DesktopSocketCapture, network string, remote netip.AddrPort) (DesktopSocketBinding, error) {
	if ctx == nil || ctx.Err() != nil || !p.Current(c, p.owner) || !(p.options.permits(network, remote) || network == "udp" && remote.IsValid() && remote.Port() == 0 && remote.Addr().IsUnspecified()) {
		return DesktopSocketBinding{}, errors.New("Linux physical destination is outside the captured policy")
	}
	return p.options.binding(p.owner, remote)
}

func (p *DesktopLinuxSocketPolicy) CreateSocket(ctx context.Context, c DesktopSocketCreation) (DesktopSocketCreated, error) {
	if ctx == nil || ctx.Err() != nil || !p.Current(c.Capture, c.Binding.Owner) {
		return DesktopSocketCreated{}, net.ErrClosed
	}
	if c.Network == "tcp" && !p.options.HostProtectionOff && p.nft != nil && p.nft.TableName == desktopLinuxNodeTable(p.capture) {
		return p.createTCP(ctx, c)
	}
	reply, file, err := p.call(ctx, desktopLinuxRequest{Operation: "create", Capture: p.capture, Creation: c}, nil, true)
	return DesktopSocketCreated{Creation: reply.Creation, File: file}, err
}

// Keep the readiness probe on the broker's original pollable socket. An
// unsupported poll falls through to the ordinary protected write. An actual
// wait observes the same write deadline and Close as the original socket.
func (p *DesktopLinuxSocketPolicy) sendReadiness(peer netip.AddrPort, raw syscall.RawConn) func() error {
	if !p.options.BufferTunnelUDP || raw == nil || !peer.IsValid() || !peer.Addr().IsGlobalUnicast() ||
		peer.Port() == 0 || peer.Port() == 53 || peer.Port() == 853 || peer != p.options.PressurePeer {
		return nil
	}
	return func() error {
		return raw.Write(func(fd uintptr) bool {
			events := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
			ready, err := unix.Poll(events[:], 0)
			return err != nil || ready != 0
		})
	}
}

// The standalone Linux WG and AWG bindings request 7 MiB for each
// direction. Linux reports twice the request for buffer accounting. The
// protected owner only uses that headroom when its existing pressure
// check finds a busy socket. Never change an interface or a sysctl.
const nativeTunnelBufferRequest = 7 << 20
const nativeQUICBufferRequest = 8 << 20 // quic-go's UDP socket budget

func (o *DesktopLinuxSocketOptions) nativeSocketRequest(peer netip.AddrPort) int {
	if !o.UnwrappedTunnelUDP || !o.BufferTunnelUDP || o.HostProtectionOff ||
		o.NaiveH3UDP || o.PeakDirectUDP || o.PressurePeer != peer || !peer.IsValid() ||
		peer.Port() == 0 || peer.Port() == 53 || peer.Port() == 853 ||
		!peer.Addr().IsGlobalUnicast() || peer.Addr().Is4In6() || peer.Addr().Zone() != "" {
		return 0
	}
	switch {
	case o.NativePacketTunnel && !o.NativeQUICSocket && !o.PeerOnlyBuffer &&
		o.PhysicalBatchPeer == peer && !o.ProxyBatchPeer.IsValid():
		return nativeTunnelBufferRequest
	case o.NativeQUICSocket && !o.NativePacketTunnel &&
		o.ProxyBatchPeer == peer && !o.PhysicalBatchPeer.IsValid():
		return nativeQUICBufferRequest
	default:
		return 0
	}
}

// Only the exact fixed tunnel owner asks to restore the send grant.
// A socket which already has more headroom keeps it. A denied growth
// request leaves the ordinary poller and its live grant checks in place.
func growNativeSend(fd, current, request int) bool {
	if (request != nativeTunnelBufferRequest && request != nativeQUICBufferRequest) || current <= 0 || current >= 2*request {
		return false
	}
	size, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF)
	if err != nil || size != current {
		return false
	}
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, request) == nil {
		return true
	}
	return growOrdinaryTunnelBuffer(fd, current, request, unix.SO_SNDBUF, "/proc/sys/net/core/wmem_max")
}

// The original Linux path polled before every protected UDP send, even on
// an empty socket. A short run of standard packets can instead use measured
// free space. Leave half the kernel grant untouched, account for at least
// two pages per datagram, and reuse at most eight slots across calls.
// An atomic native tunnel group can spend a larger, fresh measurement
// on one submission only. Unknown or contested space is never reused.
// An unknown, busy or concurrently used socket keeps the normal write gate.
func (p *DesktopLinuxSocketPolicy) prepareSendRoom(packet *desktopSocketPacket, raw syscall.RawConn) {
	if p == nil || packet == nil || packet.waitWritable == nil || !packet.connected || raw == nil || packet.socket == nil {
		return
	}
	s := packet.socket
	o := &p.options
	if !o.BufferTunnelUDP || !o.UnwrappedTunnelUDP || o.HostProtectionOff || s.broker == nil || s.broker.policy != p || s.broker.source != p ||
		s.network != "udp" || s.parent != nil || s.applicationCurrent != nil || s.scopedPolicy != nil || s.remote != o.PressurePeer ||
		(s.remote != o.PhysicalBatchPeer && s.remote != o.ProxyBatchPeer) || !s.allowed(s.remote) {
		return
	}
	socket, ok := s.packet.(*net.UDPConn)
	if !ok || socket == nil || socket.RemoteAddr() != nil {
		return
	}
	charge := max(8192, 2*os.Getpagesize())
	// available runs under desktopSendRoom.mu. One pressure event
	// restores the native allowance; a failed request is not repeated.
	restoreRequest := o.nativeSocketRequest(s.remote)
	atomicGroup := restoreRequest == nativeTunnelBufferRequest
	var observed int
	inspect := func(fd uintptr) {
		size, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		if err != nil || size < 4*charge {
			return
		}
		queued, err := unix.IoctlGetInt(int(fd), unix.TIOCOUTQ)
		if err != nil || queued < 0 {
			return
		}
		if queued > size/4 {
			if restoreRequest > 0 {
				growNativeSend(int(fd), size, restoreRequest)
				restoreRequest = 0
			}
			// Even after successful growth recheck actual readiness.
			return
		}
		observed = (size/2 - queued) / charge
		if !atomicGroup {
			observed = min(desktopSendReuseLimit, observed)
		}
	}
	packet.room = &desktopSendRoom{available: func() int {
		observed = 0
		if raw.Control(inspect) != nil {
			return 0
		}
		return observed
	}}
}

// Linux doubles receive requests for accounting. If a privileged grant is
// unavailable, use the normal per-socket limit only when it can grow this
// socket. Never change a host limit, a different socket or a larger grant.
func growTunnelReceive(fd, current, request int) bool {
	if current <= 0 || current >= 2*request {
		return false
	}
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, request) == nil {
		return true
	}
	return growOrdinaryTunnelBuffer(fd, current, request, syscall.SO_RCVBUF, "/proc/sys/net/core/rmem_max")
}

func growOrdinaryTunnelBuffer(fd, current, request, option int, limitFile string) bool {
	raw, err := os.ReadFile(limitFile)
	if err != nil {
		return false
	}
	ceiling, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || ceiling <= 0 {
		return false
	}
	grant := min(request, ceiling)
	now, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, option)
	return err == nil && now == current && 2*grant > now &&
		syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, option, grant) == nil
}

// The broker has already bound and granted this concrete UDP socket. Sample
// the first SO_MEMINFO field, SK_MEMINFO_RMEM_ALLOC, through its poller.
// The callback is serialized by the packet read lock and lives only as long
// as the connected socket. Failure leaves the existing receive policy intact.
func (p *DesktopLinuxSocketPolicy) receivePressure(peer netip.AddrPort, raw syscall.RawConn) func() {
	if !p.options.BufferTunnelUDP || !peer.IsValid() || peer.Port() == 0 || peer != p.options.PressurePeer || raw == nil {
		return nil
	}
	maximum := desktopTunnelReceiveLimit
	if p.options.AWGPQPressure || (p.options.AWGStrongUDP && peer == p.options.BurstDataPeer) {
		// The selected AWG data stream can exhaust 8 MiB before the
		// next read. Allow one more doubling only on observed pressure.
		maximum *= 2
	}
	maximum = max(maximum, 2*p.options.nativeSocketRequest(peer))
	return watchReceivePressure(raw, maximum)
}

const desktopTunnelReceiveLimit = 8 << 20

func watchReceivePressure(raw syscall.RawConn, maximum int) func() {
	// Values below are kernel accounting bytes, including packet metadata.
	// Each authorized socket grows only if at least a quarter full.
	var disabled bool
	var limit int
	sample := func(h uintptr) {
		fd := int(h)
		if limit == 0 {
			size, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
			if err != nil || size <= 0 || size >= maximum {
				disabled = true
				return
			}
			limit = size
		}
		used, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, unix.SO_MEMINFO)
		if err != nil || used < 0 {
			disabled = true
			return
		}
		if used < limit/4 {
			return
		}
		// Recheck the live value to preserve a larger external allocation.
		size, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil || size != limit {
			disabled = true
			return
		}
		// Linux reports twice the requested amount. Grow once per pressure
		// sample, using the same permission as the initial protected bind.
		request := min(limit, maximum/2)
		if !growTunnelReceive(fd, size, request) {
			disabled = true
			return
		}
		after, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		if err != nil || after <= limit || after >= maximum {
			disabled = true
			return
		}
		limit = after
	}
	return func() {
		if !disabled && raw.Control(sample) != nil {
			disabled = true
		}
	}
}

func (p *DesktopLinuxSocketPolicy) Bind(ctx context.Context, c DesktopSocketCapture, b DesktopSocketBinding, network string, raw syscall.RawConn) error {
	return p.bindSocket(ctx, c, b, network, raw, "")
}

func (p *DesktopLinuxSocketPolicy) bindSocket(ctx context.Context, c DesktopSocketCapture, b DesktopSocketBinding, network string, raw syscall.RawConn, socketID string) error {
	if ctx == nil || ctx.Err() != nil || !p.Current(c, b.Owner) || (network != "tcp4" && network != "tcp6" && network != "udp4" && network != "udp6") || raw == nil {
		return net.ErrClosed
	}
	var duplicate *os.File
	var failed error
	err := raw.Control(func(handle uintptr) {
		var st syscall.Stat_t
		if failed = syscall.Fstat(int(handle), &st); failed != nil {
			return
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK || st.Uid != p.uid {
			failed = errors.New("Linux physical descriptor has another kernel creator")
			return
		}
		peer, connected := ctx.Value(desktopDialedUDPPeer{}).(netip.AddrPort)
		matched := connected && peer.IsValid() && peer == p.options.PressurePeer
		if p.options.BufferTunnelUDP && (!p.options.PeerOnlyBuffer || matched) && (network == "udp4" || network == "udp6") {
			// Keep receive bursts on this protected tunnel socket. Linux reports
			// twice the requested bytes, including the kernel packet metadata.
			// Use existing privileges only on our tunnel. Other processes
			// keep the previous best-effort request. Never shrink a bigger queue.
			request := 1 << 20
			if p.options.UnwrappedTunnelUDP {
				// Without the extra relay, bursts arrive directly from the
				// inner service. The socket needs to absorb a longer gap.
				request = 2 << 20
				if p.options.NaiveH3UDP {
					// A stalled QUIC reader can fill the 4 MiB Linux receive
					// queue. Reserve another 2 MiB of socket accounting only
					// for this node's unwrapped Naive HTTP/3 association.
					request += 1 << 20
				} else if p.options.PQWireGuardUDP {
					// Keep room on a PQ session when a reader falls behind in
					// a burst. Allow another 1 MiB of Linux queue accounting.
					request += 512 << 10
				}
			}
			// Match the unwrapped receive budget on the exact Direct AES
			// data peer. Linux accounts twice the requested bytes.
			if connected && peer.IsValid() && peer == p.options.BurstDataPeer {
				request = 2 << 20
				if p.options.PeakDirectUDP || p.options.AWGStrongUDP {
					// The dedicated WG and AWG queues can fill while
					// the reader is descheduled. Use the existing peak allowance
					// at bind time, before the first pressure sample is possible.
					request = desktopTunnelReceiveLimit / 2
				} else if p.options.AWGFastUDP {
					request += 640 << 10
				} else if p.options.UnwrappedTunnelUDP {
					request += 128 << 10
				}
			}
			fd := int(handle)
			if n, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF); e == nil {
				growTunnelReceive(fd, n, request)
			}
		}
		fd, e := syscall.Dup(int(handle))
		if e != nil {
			failed = e
			return
		}
		syscall.CloseOnExec(fd)
		duplicate = os.NewFile(uintptr(fd), "routervpn-guardian-binding")
	})
	if duplicate != nil {
		defer duplicate.Close()
	}
	if err != nil || failed != nil {
		return errors.Join(err, failed)
	}
	_, file, err := p.call(ctx, desktopLinuxRequest{Operation: "bind", Capture: c, Creation: DesktopSocketCreation{Capture: c, Binding: b, Network: network, SocketID: socketID}}, duplicate, true)
	if file != nil {
		file.Close()
		return errors.New("Linux bind unexpectedly returned a descriptor")
	}
	return err
}

func (p *DesktopLinuxSocketPolicy) Grant(ctx context.Context, g DesktopSocketGrant) (DesktopSocketReceipt, error) {
	if ctx == nil || ctx.Err() != nil || !p.Current(g.Capture, g.Binding.Owner) || !p.options.permits(g.Network, g.Remote) {
		return DesktopSocketReceipt{}, desktopSocketUnsubmittedGrant(g, net.ErrClosed)
	}
	reply, file, err := p.call(ctx, desktopLinuxRequest{Operation: "grant", Capture: p.capture, Grant: g}, nil, true)
	if file != nil {
		file.Close()
		return DesktopSocketReceipt{}, errors.New("Linux grant unexpectedly returned a descriptor")
	}
	return reply.Receipt, err
}

// A socket assigned a port by bind(0) can lose its local port as soon
// as Linux disconnects TCP, even while the guardian retains the descriptor.
// For protected node connections prefer an explicit ephemeral port. There
// is a single bind attempt and no change to system or firewall settings.
// A collision or an unavailable range keeps the ordinary kernel allocation.
func (p *DesktopLinuxSocketPolicy) bindNodeTCP(raw syscall.RawConn, addr netip.Addr) (*desktopSocketKeeper, netip.AddrPort, error) {
	if p != nil && p.nft != nil && !p.options.HostProtectionOff && p.nft.TableName == desktopLinuxNodeTable(p.capture) && p.Current(p.capture, p.owner) {
		if port := desktopLinuxEphemeralPort(); port != 0 {
			k, local, err := desktopSocketBindTCPPort(raw, addr, port)
			if err == nil || k != nil || local.IsValid() || !(errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM)) {
				return k, local, err
			}
		}
	}
	return desktopSocketBindTCP(raw, addr)
}

func desktopLinuxEphemeralPort() uint16 {
	const path = "/proc/sys/net/ipv4/"
	raw, e := os.ReadFile(path + "ip_local_port_range")
	if e != nil {
		return 0
	}
	reserved, e := os.ReadFile(path + "ip_local_reserved_ports")
	if e != nil {
		return 0
	}
	minimum, e := os.ReadFile(path + "ip_unprivileged_port_start")
	if e != nil {
		return 0
	}
	return desktopLinuxAvailablePort(string(raw), string(minimum), string(reserved))
}

// Never select a privileged port or take over a custom allocation policy.
// A restricted range or an administrator's reservations keep bind(0).
func desktopLinuxAvailablePort(span, minimum, reserved string) uint16 {
	if strings.TrimSpace(reserved) != "" {
		return 0
	}
	bounds := strings.Fields(span)
	if len(bounds) != 2 {
		return 0
	}
	start, ea := strconv.ParseUint(bounds[0], 10, 16)
	end, eb := strconv.ParseUint(bounds[1], 10, 16)
	if ea != nil || eb != nil || start < 1024 || end < start+4095 {
		return 0
	}
	free, e := strconv.ParseUint(strings.TrimSpace(minimum), 10, 16)
	if e != nil || start < free {
		return 0
	}
	n, e := rand.Int(rand.Reader, big.NewInt(int64(end-start+1)))
	if e != nil {
		return 0
	}
	return uint16(start + n.Uint64())
}

// A reader that just drained a large response may stop between segments.
// Check for a final response or acknowledgment after the consumer exits. Never
// read payload, write data, renew the permit or extend its lifetime here.
// This runs at final close only, never between reads on an active stream.
func (p *DesktopLinuxSocketPolicy) desktopCheckTCPBurst(fd int, receipt *DesktopSocketReceipt) {
	unread, err := unix.IoctlGetInt(fd, unix.TIOCINQ)
	if err != nil {
		return
	}
	info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if err != nil {
		return
	}
	timeout := desktopBurstWait(info, receipt, time.Now().UnixMilli())
	if timeout == 0 {
		return
	}
	if unread == 0 {
		events := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, e := unix.Poll(events[:], timeout)
		if e != nil || n != 1 || events[0].Revents != unix.POLLIN {
			return
		}
	}
	if info.Unacked != 1 {
		return
	}
	// A short final write may need a delayed ACK even when the receive
	// queue is already readable. Only follow that ACK when there is
	// confirmed unread data and the application has stopped both directions.
	unread, err = unix.IoctlGetInt(fd, unix.TIOCINQ)
	if err != nil || unread <= 0 {
		return
	}
	p.desktopWaitFinalACK(fd, receipt, info)
}

const desktopTCPRecentMS = 100

// Cap the time at the earlier of the original connection's retransmission
// interval and the live-response window. Recheck the outstanding bytes
// with backoff and stop immediately on shutdown. This path does not read
// application data, rearm the network lease or delay its expiration.
func (p *DesktopLinuxSocketPolicy) desktopWaitFinalACK(fd int, receipt *DesktopSocketReceipt, info *unix.TCPInfo) {
	budget := min(time.Duration(info.Rto)*time.Microsecond, desktopTCPRecentMS*time.Millisecond)
	if budget <= 0 || info.Snd_mss == 0 {
		return
	}
	until := time.Now().Add(budget)
	step := min(4*time.Millisecond, max(time.Millisecond, time.Duration(info.Rtt)*time.Microsecond))
	var timer *time.Timer
	for {
		if !p.Current(receipt.Grant.Capture, receipt.Grant.Binding.Owner) {
			return
		}
		pending, err := unix.IoctlGetInt(fd, unix.TIOCOUTQ)
		if err != nil || pending <= 0 || uint64(pending) > uint64(info.Snd_mss) {
			return
		}
		now := time.Now()
		pause := min(step, until.Sub(now))
		if pause <= 0 || !receipt.freshAt(now.UnixMilli()) || !receipt.freshAt(now.Add(pause+time.Millisecond).UnixMilli()) {
			return
		}
		if timer == nil {
			timer = time.NewTimer(pause)
		} else {
			timer.Reset(pause)
		}
		select {
		case <-p.monitorStop:
			timer.Stop()
			return
		case <-timer.C:
		}
		step = min(2*step, 8*time.Millisecond)
	}
}

func desktopBurstWait(info *unix.TCPInfo, receipt *DesktopSocketReceipt, now int64) int {
	// A final short write can be acknowledged by the next response segment.
	// Permit that one segment to arrive. The separate termination check still
	// requires zero outstanding bytes after the wait.
	if !desktopRecentTCPReply(info) || info.State != desktopTCPEstablished || info.Unacked > 1 || info.Notsent_bytes != 0 {
		return 0
	}
	// Keep the readiness budget within the current permit. Account for
	// timer granularity on short local RTTs and cap it on slow links.
	timeout := min(10, max(2, int((2*uint64(info.Rtt)+999)/1000)))
	if !receipt.freshAt(now) || !receipt.freshAt(now+int64(timeout)+1) {
		return 0
	}
	return timeout
}

const desktopTCPEstablished = 1 // Linux TCP_ESTABLISHED

func desktopRecentTCPReply(info *unix.TCPInfo) bool {
	// A short segment is conclusive only after a sustained transfer. TCP_INFO
	// measures received bytes on this stream and last-data age in milliseconds.
	return info.Bytes_received >= 1<<20 && info.Last_data_recv <= desktopTCPRecentMS
}

// Only final, joined shutdown can reach this code. For a cancelled bulk
// download Linux normally tells the sender to stop when it discards unread
// data. The retained guardian file delays that notification past revoke.
// Never interrupt a write, a drained reply or an ordinary half-close.
func desktopEndUnreadTCP(fd int, k *desktopSocketKeeper, local netip.AddrPort) bool {
	if k == nil || k.file == nil || k.fixedTCP != local || !local.IsValid() || local.Port() == 0 {
		return false
	}
	// Leave short control messages and ordinary half-closes alone.
	const bulkReply = 16 << 10
	unread, e := unix.IoctlGetInt(fd, unix.TIOCINQ)
	if e != nil || unread <= 0 {
		return false
	}
	pending, e := unix.IoctlGetInt(fd, unix.TIOCOUTQ)
	if e != nil || pending != 0 {
		return false
	}
	info, e := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
	if e != nil || info.State != desktopTCPEstablished || info.Unacked != 0 || info.Notsent_bytes != 0 ||
		(unread < bulkReply && !desktopRecentTCPReply(info)) {
		return false
	}
	ctrl, e := k.file.SyscallConn()
	if e != nil {
		return false
	}
	var owned, original syscall.Stat_t
	if syscall.Fstat(fd, &original) != nil || original.Ino == 0 {
		return false
	}
	var ended bool
	err := ctrl.Control(func(held uintptr) {
		if int(held) == fd || syscall.Fstat(int(held), &owned) != nil || owned.Dev != original.Dev || owned.Ino != original.Ino {
			return
		}
		for _, opt := range []int{unix.SO_REUSEADDR, unix.SO_REUSEPORT} {
			v, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, opt)
			if err != nil || v != 0 {
				return
			}
		}
		// End this socket's connection without releasing the retained bind.
		// The same permission is still revoked and verified by the original owner.
		addr := unix.RawSockaddr{Family: unix.AF_UNSPEC}
		_, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&addr)), unsafe.Sizeof(addr))
		ended = errno == 0
	})
	return err == nil && ended
}

// The guardian retains a duplicate of the TCP descriptor until the port
// is no longer permitted. Closing the final handle may then be too late
// for the server to receive a close. Notify it before revocation,
// without a new write or a change to the firewall.
func (p *DesktopLinuxSocketPolicy) finishSocketWrite(conn net.Conn, ack DesktopSocketReceipt, keeper *desktopSocketKeeper) {
	g := ack.Grant
	c, ok := conn.(*desktopImportedTCP)
	if !ok || c == nil || c.TCPConn == nil || c.remote != g.Remote || g.Network != "tcp" || g.Application ||
		g.Sequence == 0 || g.Binding.InterfaceName == "" || g.Local.Addr() != g.Binding.LocalAddress ||
		!p.Current(g.Capture, g.Binding.Owner) || p.options.HostProtectionOff || !p.options.permits(g.Network, g.Remote) {
		return
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	// The FD is pinned for this callback. An incomplete dial, a retired
	// peer, or a changed interface must only follow normal cleanup.
	_ = raw.Control(func(handle uintptr) {
		fd := int(handle)
		local, e := desktopSocketLocal(fd)
		if e != nil || local != g.Local {
			return
		}
		remote, e := desktopLinuxSOCKSPeer(fd)
		if e != nil || remote != g.Remote {
			return
		}
		device, e := desktopLinuxBoundDevice(fd)
		if e != nil || device != g.Binding.InterfaceName {
			return
		}
		if keeper != nil && keeper.fixedTCP == local && p.nft != nil && p.nft.TableName == desktopLinuxNodeTable(p.capture) {
			p.desktopCheckTCPBurst(fd, &ack)
			if !p.Current(g.Capture, g.Binding.Owner) || !ack.freshAt(time.Now().UnixMilli()) {
				return
			}
			// Re-read all queue and connection state. A readable event alone
			// can also be a FIN and can never authorize a reset.
			if desktopEndUnreadTCP(fd, keeper, local) {
				return
			}
		}
		// This hint can race with peer closure. Even if it fails we still
		// revoke and verify the original grant before closing any handles.
		_ = syscall.Shutdown(fd, syscall.SHUT_WR)
	})
}

func (p *DesktopLinuxSocketPolicy) Revoke(ctx context.Context, g DesktopSocketGrant) error {
	if ctx == nil || ctx.Err() != nil || g.Capture != p.capture || g.Binding.Owner != p.owner {
		return net.ErrClosed
	}
	_, file, err := p.call(ctx, desktopLinuxRequest{Operation: "revoke", Capture: p.capture, Grant: g}, nil, false)
	if file != nil {
		file.Close()
		return errors.New("Linux revoke unexpectedly returned a descriptor")
	}
	if err == nil {
		return p.nft.absent(ctx, g)
	}
	// A dead guardian never lets a stale permit release a bound source port.
	// Kernel expiry may remove it, but the independent exact absent readback is
	// still required. Its dedicated account remains quarantined on this path.
	select {
	case <-p.joined:
		return p.nft.absent(ctx, g)
	default:
		return err
	}
}

func (p *DesktopLinuxSocketPolicy) Cancel() {
	if p != nil {
		if !p.closing.Swap(true) && p.monitorStop != nil {
			close(p.monitorStop)
		}
		p.current.Store(false)
	}
}

func (p *DesktopLinuxSocketPolicy) Close(ctx context.Context) (closeErr error) {
	if p == nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		return net.ErrClosed
	}
	defer func() {
		if closeErr == nil {
			closeErr = p.nativeGuardian.close(ctx)
			if closeErr == nil && p.nft != nil {
				p.closeAcknowledged.Store(true)
			}
		}
	}()
	p.Cancel()
	if p.parentStop != nil {
		p.parentStop()
	}
	select {
	case <-p.monitorDone:
	case <-ctx.Done():
		return ctx.Err()
	}
	if !p.offDescriptorsRetired() {
		return errors.New("Linux Off source still owns returned native descriptors")
	}
	if p.nft == nil {
		p.channel.Close()
		select {
		case <-p.joined:
			// Preparation could not transfer even one socket or install a tuple.
			// The helper's managed UID remains quarantined on exceptional exit.
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case <-p.joined:
		if err := p.nft.close(ctx); err != nil {
			return err
		}
		// An interrupted owner never deletes its quarantined account. Successful
		// kernel cleanup + creator/native descriptor join is sufficient to close
		// the source; retaining the identity prevents accidental reuse.
		return nil
	default:
	}
	_, file, err := p.call(ctx, desktopLinuxRequest{Operation: "finish", Capture: p.capture}, nil, false)
	if file != nil {
		file.Close()
		err = errors.New("Linux finish unexpectedly transferred a descriptor")
	}
	if err != nil {
		return err
	}
	p.channel.Close()
	select {
	case <-p.joined:
	case <-ctx.Done():
		return ctx.Err()
	}
	if p.joinErr != nil {
		return p.joinErr
	}
	return p.nft.allAbsent(ctx)
}

func (p *DesktopLinuxSocketPolicy) ReleaseSocket(ctx context.Context, c DesktopSocketCreation) error {
	if ctx == nil || ctx.Err() != nil || c.Capture != p.capture || c.Binding.Owner != p.owner {
		return net.ErrClosed
	}
	_, file, err := p.call(ctx, desktopLinuxRequest{Operation: "release", Capture: p.capture, Creation: c}, nil, false)
	if file != nil {
		file.Close()
		return errors.New("Linux socket release transferred a descriptor")
	}
	if err == nil {
		return p.releaseOffDescriptor(ctx, c)
	}
	select {
	case <-p.joined:
		if err := p.releaseOffDescriptor(ctx, c); err != nil {
			return err
		}
		if !p.offDescriptorsRetired() {
			return nil
		}
		return p.nft.close(ctx)
	default:
		return err
	}
}

func (p *DesktopLinuxSocketPolicy) monitor() {
	defer close(p.monitorDone)
	tick := time.NewTicker(750 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-p.joined:
			return
		case <-p.monitorStop:
			// Wake an idle monitor immediately. A probe already on the
			// authenticated stream still owns its request through receipt.
			return
		case <-tick.C:
		}
		if p.closing.Load() {
			return
		}
		if !p.Current(p.capture, p.owner) {
			p.current.Store(false)
			return
		}
		if _, err := p.probe(); err != nil {
			p.current.Store(false)
			return
		}
	}
}

func (p *DesktopLinuxSocketPolicy) probe() (bool, error) {
	// The monitor shares the captured request stream with foreground socket
	// operations. Start its bounded readback only after fair serialized
	// admission; waiting for another owner supplies no fresh observation.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing.Load() {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, file, err := p.callLocked(ctx, desktopLinuxRequest{Operation: "probe", Capture: p.capture}, nil, true)
	if file != nil {
		file.Close()
		err = errors.New("Linux heartbeat transferred a descriptor")
	}
	if err == nil {
		p.observed.Store(time.Now().UnixMilli())
	}
	return true, err
}

// A queued renewal can be canceled before the guardian sees it. Revoke
// must still identify the last submitted grant. Once a send is attempted
// its outcome is uncertain, so never report an unsubmitted grant there.
func (r desktopLinuxRequest) beforeSendError(err error) error {
	if r.Operation == "grant" {
		return desktopSocketUnsubmittedGrant(r.Grant, err)
	}
	return err
}

func (p *DesktopLinuxSocketPolicy) call(ctx context.Context, request desktopLinuxRequest, file *os.File, requireCurrent bool) (desktopLinuxReply, *os.File, error) {
	if ctx == nil || ctx.Err() != nil {
		return desktopLinuxReply{}, nil, request.beforeSendError(net.ErrClosed)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.callLocked(ctx, request, file, requireCurrent)
}

// callLocked retains one complete captured request/receipt under mu. Ordinary
// caller cancellation and the existing channel deadline remain authoritative.
func (p *DesktopLinuxSocketPolicy) callLocked(ctx context.Context, request desktopLinuxRequest, file *os.File, requireCurrent bool, extra ...DesktopSocketCreation) (desktopLinuxReply, *os.File, error) {
	if ctx.Err() != nil || requireCurrent && !p.Current(p.capture, p.owner) {
		return desktopLinuxReply{}, nil, request.beforeSendError(net.ErrClosed)
	}
	if request.Operation == "create" || request.Operation == "bind" || request.Operation == "grant" || request.Operation == "socks-associate" {
		// The request may complete after a lost receipt. Mark admission before
		// sending, even if the resulting native owner needs exceptional cleanup.
		p.socketActivity = true
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := p.channel.SetDeadline(deadline); err != nil {
		return desktopLinuxReply{}, nil, request.beforeSendError(err)
	}
	p.sequence++
	request.Sequence = p.sequence
	var message any = request
	if len(extra) != 0 {
		message = desktopLinuxControlRequest{desktopLinuxRequest: request, ReadyTCP: extra}
	}
	if err := desktopLinuxSend(p.channel, message, file); err != nil {
		p.current.Store(false)
		return desktopLinuxReply{}, nil, err
	}
	var reply desktopLinuxReply
	received, err := desktopLinuxReceive(p.channel, &reply, uint32(p.command.Process.Pid), 0)
	// Record a transferred socket before dropping the same mutex that closes
	// the original source. Even a failed/late receipt leaves its descriptor
	// owned until the caller closes it and retires this exact creation.
	if p.options.HostProtectionOff && request.Operation == "create" && received != nil {
		err = errors.Join(err, p.retainOffDescriptor(request.Creation, received))
	}
	if err != nil || reply.Sequence != request.Sequence || reply.Capture != p.capture || reply.Error != "" {
		p.current.Store(false)
		if err != nil || reply.Sequence != request.Sequence || reply.Capture != p.capture {
			// An unknown result cannot be followed by another request on a
			// shifted sequence. EOF makes the independent guardian retire all
			// permits/handles; Revoke still requires actual absent readback.
			p.channel.Close()
		}
		return reply, received, errors.Join(err, fmt.Errorf("Linux physical guardian rejected or lost %s: %s", request.Operation, reply.Error))
	}
	return reply, received, nil
}

func desktopLinuxOwner(c DesktopSocketCapture, uid uint32, account string, generation uint64) DesktopSocketKernelOwner {
	identity := sha256.Sum256([]byte(fmt.Sprintf("routervpn-linux-physical-v1:%s:%s:%s:%d:%s:%d:%d", c.SessionID, c.SourceSHA256, c.NetworkID, uid, account, generation, os.Getpid())))
	return DesktopSocketKernelOwner{Kind: "unix-isolated-uid", IdentitySHA256: hex.EncodeToString(identity[:]), Generation: generation, ProcessID: uint32(os.Getpid())}
}

func desktopLinuxBindingEqual(a, b DesktopSocketBinding) bool {
	return a == b && strings.TrimSpace(a.InterfaceName) == a.InterfaceName
}
