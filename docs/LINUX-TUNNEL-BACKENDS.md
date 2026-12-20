# Linux tunnel backends

The **default is `auto`** for WireGuard and AmneziaWG. On a compatible Linux Docker host, the server first asks the host kernel to create the requested kind of interface. When the driver is unavailable, the bundled Go implementation can run the same protocol. You do not need to change the client profile to select the server backend.

## Before changing an AI Board

The Docker host runs the tunnel. On an ASUS system with a separate AI Board, check the AI Board itself. A WireGuard option in the router firmware says nothing about which drivers the board provides.

Use the Portainer console of the running `router-vpn-wireguard` or `router-vpn-awg2` container to inspect the host kernel and its read-only module inventory. These checks do not start an interface.

```sh
uname -rm
dir=/lib/modules/$(uname -r)
ls -d /sys/module/wireguard /sys/module/amneziawg 2>/dev/null || true
grep -Ei 'wireguard|amneziawg' "$dir/modules.builtin" "$dir/modules.dep" 2>/dev/null || true
ip -d link show dev wg0
ip -d link show dev awg0
```

An entry in the module inventory shows a possible driver. Check the active interface type after setup. A missing directory or missing index can also mean that the container cannot see the host files.

- Plain WireGuard needs the Linux `wireguard` driver.
- Fast and Strong both need the Linux `amneziawg` driver and compatible AmneziaWG tools. The kernel must support the exact obfuscation parameters in the generated configuration. Keep the padding, header ranges and handshake settings. Plain WireGuard cannot substitute for AmneziaWG.
- On a distribution-managed Linux host, use the matching kernel package and the distribution or vendor driver for the running kernel. Follow the [WireGuard installation guide](https://www.wireguard.com/install/) and the [AmneziaWG module instructions](https://github.com/amnezia-vpn/amneziawg-linux-kernel-module). A DKMS build needs matching development files. Some builds also need the full matching source tree.
- On a vendor appliance, use a driver or firmware supplied for that exact board build. If the driver is unavailable, leave `auto` selected or choose `go`. Do not transplant an Ubuntu module, force a module version, or disable signing checks. A matching version number alone does not establish that a module is compatible. See the [Linux external module guide](https://docs.kernel.org/kbuild/modules.html).

Neither the images nor the launchers compile, install, or force-load a module. The host may automatically load its installed driver during normal interface creation.

### If the appliance has no driver

For example, a GT-BE19000AI AI Board running the Synaptics Dolphin Linux 5.15.140 ARM64 build had neither driver in the installed module tree. Other firmware versions may differ. The [Synaptics 5.15.140 build recipe](https://github.com/synaptics-astra/meta-synaptics/blob/kirkstone_5.15_v1.8.0/recipes-kernel/linux/linux-syna_5.15.140.bb) references both a base tree and vendor overlays. Its version string alone cannot identify an appliance build.

Ask the appliance vendor for WireGuard and AmneziaWG drivers for the **AI Board firmware** or a matching kernel build kit. Include the output of `uname -rmv` from the board, its firmware release and model. A build kit should include the complete matching source and patches, final kernel configuration, generated headers, symbol information, toolchain requirements and module signing policy. Do not include node bundles, keys or tokens. If the vendor supplies supported drivers, follow its host installation instructions, then recreate only the relevant VPN service with `auto` and confirm the link type.

## Server settings

Use an approved server release that includes this feature. In Portainer, edit the stack environment. For a terminal installation, export the settings before the first install or edit the existing private `/opt/router-vpn/.env` before the normal update. Keep all other settings and credentials intact.

```dotenv
ROUTER_VPN_WG_BACKEND=auto
ROUTER_VPN_AWG_BACKEND=auto
```

| Value | Behavior |
| --- | --- |
| `auto` | Prefer the matching kernel driver. Use Go if the driver is unavailable. |
| `kernel` | Require the matching driver. Stop on failure and report the error. |
| `go` | Use the included userspace engine even when a compatible kernel driver exists. |

The two choices are independent. To use the kernel for WireGuard and Go for both AWG modes, set the first value to `kernel` and the second to `go`. Fast and Strong share the AWG service. A change to its backend affects both, including their dependent paths.

Redeploy the affected service using the normal release procedure when an interruption is acceptable. A driver change disconnects that service's peers. Existing keys, peer authorizations, DNS and forwarding rules are independent of this choice.

## Confirm the running implementation

Look for `backend=kernel` or `backend=go` and the requested value in the service log. Confirm that the service remains up. The detailed link output above should show `wireguard` or `amneziawg` for kernel links and `tun` for Go links. When testing, check a recent handshake, increasing traffic counters and an authenticated connection to a known service. Avoid sharing configuration dumps.

An invalid profile, an occupied interface name or a kernel that drops requested AWG fields must be corrected. The launcher will not silently downgrade the configuration. To roll back a tested driver, set that service to `go` and redeploy the affected service. No key rotation is needed.

The Go queue profile, queue-worker count and AWG LAN timing option apply to userspace only. A kernel path has its own queue behavior. Measure against a direct connection on the same network before drawing performance conclusions.

## Congestion feedback and multicore encryption

The Go servers can use Explicit Congestion Notification (ECN) when queue control is active and TCP marks the traffic as capable. The two TCP endpoints must support it. When congestion occurs, the ordered sender can signal the next eligible data segment of the same flow before encryption. The server never rewrites sealed packets. Unmarked traffic and unsupported packets keep the normal queue behavior. Congestion can still cause loss.

On a supported Linux quick client with passive ECN enabled, the launcher asks for ECN negotiation only when adding its own tunnel routes. This covers WG, AWG and their bases in PQ, MAX and ALL. The request follows the route lifetime and leaves global network settings alone. Unsupported route options fall back to the original route creation. The server does not change its routes to enable negotiation. The Linux desktop app and mobile clients have their own networking stacks.

AmneziaWG can give half a large batch to an idle encryption worker. A busy worker pool handles it as before. Each worker keeps its own encryption scratch and consumes fresh random bytes. Transmission stays in order. This is independent of the optional queue readiness workers.

## Scope

The server choice applies to the WireGuard and AmneziaWG interfaces. The same choice covers that base when Rosenpass, MAX or ALL uses it. The additional layers and their authentication still run. An external node manages its own server.

The standalone Linux quick launchers accept the same two variables for their own end of a connection. The default still uses the system quick tool and its normal kernel preference. Explicit Go selection requires the corresponding Go executable on that Linux system. A client and server can use different implementations of the same protocol. The server environment does not replace a native app's protected tunnel backend.

Shadowsocks, ShadowsocksR, TLS/WebSocket, REALITY, XHTTP, Naive HTTP/2 and HTTP/3, Hysteria2, OverTLS and SOCKS are separate transports or proxies. This project has no drop-in Linux kernel engine for those full protocol stacks. The same applies to their mode combinations. Linux socket and TLS offloads do not perform all the proxy, authentication and routing work. Existing implementations stay available.
