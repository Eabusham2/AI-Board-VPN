# AI-Board-VPN modes

The server keeps **20 raw runtime profiles** ordered from lightest/fastest to strongest/heaviest. The app normally presents **16 logical modes** from `configs/client/logical-modes.json`, combining WireGuard/AmneziaWG variants behind a base selector where they are compatible.

Availability is dynamic. A profile is Ready only when its generated configuration/dependencies validate on the current node/client; this document does not override the real checker result. The native app mode surface must show the same semantic contract on every platform where that mode exists:

```text
logical mode
layers / stack
engineering added-latency estimate
engineering traffic-overhead estimate
engineering speed-loss estimate
runtime readiness
exact readiness / unavailability reason
actual runtime/base/fallback after connection
```

The estimate ranges are catalog guidance, not measured promises. **Readiness and exact reason are live runtime facts.** Setup Center separately labels server/source generation readiness so it never pretends a generated home-node profile proves that Windows, macOS, Linux, Android, or iOS has a compatible local dataplane. Unsupported platform graphs stay unavailable.

## Choosing an AES layer

For a paired board, choose **Direct AES-256-GCM** in Start Layer to protect the
connection without adding a Shadowsocks proxy. Both the app and the board must
support it. On standalone paired connections, the old plain AES setting
now selects Direct AES too. Saved settings used by external profiles and
multihop routes keep their original transport requirements.

* **Off** leaves the selected transport's encryption in place.
* **Direct AES-256-GCM** uses mutually authenticated TLS for streams. For UDP,
  the app and board establish keys with DTLS 1.3, then protect each packet with
  SRTP AES-256-GCM. The receiver verifies the packet before delivery and
  rejects replays. WireGuard and AmneziaWG keep their own encryption.
  Compare performance with the same mode and route with the layer off.
* **Shadowsocks AES + XOR** keeps the Shadowsocks 2022 wrapper because
  whitening is part of that protocol. XOR adds obfuscation only.

Direct AES reuses an existing authenticated AES-256-GCM path, including
standalone Shadowsocks and the required Shadowsocks middle in complete MAX.
For split transports the app checks TCP and UDP separately. In an ordered
CUSTOM profile, the outermost unit determines which connection needs wrapping.
External profiles and multihop do not accept this option.

The board and app derive separate protocol keys from the paired device's
existing 256-bit credential. Direct traffic uses the existing Start Layer
port. The board authenticates the session before forwarding to a permitted
local service. A failed handshake does not retry in plaintext or switch to
Shadowsocks. The official WireGuard app cannot use this additional layer.

Update the board before selecting Direct AES on a new client. The updated
board still accepts the previous Direct AES format. A new client requires
the new packet format for UDP. It adds 36 bytes toward the board and 28
bytes on replies, in addition to the outer IP and UDP headers.

## Raw runtime catalog

| # | Runtime profile | Main stack | Added ping | Traffic increase | Speed loss |
|---:|---|---|---:|---:|---:|
| 1 | WireGuard Raw | WireGuard | 0.1–0.8 ms | +3–5% | 0.5–2% |
| 2 | AmneziaWG 2 Fast | AmneziaWG + light obfuscation | 0.2–1.5 ms | +4–7% | 0.7–3% |
| 3 | WireGuard + Rosenpass PQ | WireGuard + live Rosenpass hybrid-PQ PSK rotation | 0.2–1.2 ms | +3–6% | 0.7–3% |
| 4 | Shadowsocks 2022 | Shadowsocks 2022 | 0.8–3.5 ms | +4–9% | 2–8% |
| 5 | AmneziaWG 2 Strong | AmneziaWG + stronger randomized obfuscation | 0.3–2.5 ms | +6–12% | 1.5–6% |
| 6 | AmneziaWG 2 + Rosenpass PQ | AmneziaWG + Rosenpass hybrid-PQ PSK rotation | 0.4–3 ms | +6–13% | 2–7% |
| 7 | VLESS + REALITY + Vision | VLESS + TCP + REALITY + Vision + Chrome-style fingerprint | 0.7–3 ms | +4–8% | 2–6% |
| 8 | Hysteria2 + QUIC + Salamander | Hysteria2 + QUIC + Salamander | 0.8–4 ms | +6–12% | 3–10% |
| 9 | PQ VLESS + REALITY + Vision | hybrid-PQ VLESS + REALITY + Vision | 0.9–3.5 ms | +5–10% | 2.5–7% |
| 10 | Shadowsocks + V2Ray TLS | Shadowsocks 2022 + V2Ray SIP003 WebSocket/TLS; UDP fallback path | 1.5–6 ms | +7–14% | 4–12% |
| 11 | Naive HTTPS HTTP/2 | Naive HTTPS + H2 + UDP-over-TCP | 2–8 ms | +8–18% | 6–16% |
| 12 | Naive HTTPS HTTP/3 + QUIC | Naive HTTPS + H3/QUIC | 1.5–7 ms | +8–18% | 5–15% |
| 13 | Dual Transport | REALITY/Vision for TCP + Hysteria2/QUIC for UDP | 1–5 ms | +6–14% | 3–12% |
| 14 | PQ REALITY + XHTTP + FinalMask | PQ VLESS + REALITY + XHTTP + FinalMask | 1.5–7 ms | +7–15% | 5–14% |
| 15 | PQ Dual Transport | PQ REALITY/Vision for TCP + Hysteria2/QUIC for UDP | 2–9 ms | +10–22% | 7–18% |
| 16 | MAX QUIC — PQ WireGuard base | WG + Rosenpass PQ → Shadowsocks 2022 → Hysteria2/QUIC | 4–16 ms | +20–70% | 15–40% |
| 17 | MAX QUIC — PQ AmneziaWG base | AWG + Rosenpass PQ → Shadowsocks 2022 → Hysteria2/QUIC | 4.5–18 ms | +23–75% | 17–43% |
| 18 | MAX TLS — PQ WireGuard base | WG + Rosenpass PQ → Shadowsocks 2022 → PQ REALITY/XHTTP/FinalMask | 5–20 ms | +25–80% | 18–45% |
| 19 | MAX TLS — PQ AmneziaWG base | AWG + Rosenpass PQ → Shadowsocks 2022 → PQ REALITY/XHTTP/FinalMask | 5.5–22 ms | +28–85% | 20–48% |
| 20 | ALL | health-tested MAX TLS branches, then MAX QUIC fallback branches | 5–25 ms | +25–100% | 18–60% |

These latency/traffic/speed values are engineering estimate ranges, not guarantees. Travel distance back to the home node is separate.

## Logical app model

The app does **not** need duplicate rows such as `MAX TLS WG` and `MAX TLS AWG`. Compatible logical modes expose:

```text
Base: Auto
Base: WireGuard
Base: AmneziaWG
Base: Shadowsocks 2022 (Raw only)
```

Choose **Settings → Tunnel base → Shadowsocks 2022**, then connect with **Raw tunnel**.
This reuses the paired node's standalone Shadowsocks 2022 profile, including
its native AES, DNS policy and compatible Jumbo TUN option. It adds no second
proxy. The standalone Shadowsocks shortcut stays available. Auto and base
fallback continue to use WireGuard and AmneziaWG only. Choose one of those
two bases or Auto before using Rosenpass PQ, MAX TLS, MAX QUIC or ALL.

If the preferred base is unavailable and the alternate succeeds, AI-Board-VPN must report the actual fallback instead of silently claiming the preferred base stayed active.

The 16 logical choices are:

1. Raw tunnel
2. Base tunnel + Rosenpass PQ
3. AmneziaWG Strong
4. Shadowsocks 2022
5. VLESS + REALITY + Vision
6. Hysteria2 + QUIC + Salamander
7. PQ VLESS + REALITY + Vision
8. Shadowsocks + V2Ray TLS
9. Naive HTTPS HTTP/2
10. Naive HTTPS HTTP/3 + QUIC
11. Dual Transport
12. PQ REALITY + XHTTP + FinalMask
13. PQ Dual Transport
14. MAX QUIC
15. MAX TLS
16. ALL

## AUTO / SMART AUTO / CUSTOM

**AUTO** tries eligible runtime profiles from lightest upward and stops at the first path that actually starts and passes health checks.

**SMART AUTO** gets connected first, remembers the last-good stack, tests declared simplifications/replacements, and restores the last-good path when a reduction fails.

The desktop controller normally returns the first verified connection and
compares paths in the background. When `optimizing` is true, the response
describes the initial connection. Check the current runtime in `/api/status`.
If the initial speed measurement is unavailable, SMART keeps the verified path.

For metered or isolated networks, authenticated desktop API clients can use
`POST /api/strategy/smart-auto?optimization=connectivity`. This skips bulk
speed tests, tries the configured simplifications using the same connection
and DNS checks, and waits for selection or restoration before replying.
It does not rank paths by speed. Omitting the parameter or selecting
`optimization=measured` keeps the normal background behavior.

On Linux, SMART can try WireGuard from WG-PQ, or Hysteria2 and Naive H2 from Naive H3. With Kill Switch Off, the installed controller checks that the old firewall guard is absent and saves the working bundled graph and live tunnel MTU before stopping the wrapper. With On-connect or Always, a new connection on a native installation starts under the retained Linux controller. That owner can stage a successor, transfer protection and restore the captured source, selected DNS and live MTU if its trial fails. This applies to Start Layer Off, AES-256-GCM and AES-256-GCM with XOR whitening. A protected wrapper started under its earlier owner keeps its working connection when it cannot transfer its guard.

The Linux release qualification exercises those transitions with independent peers, the packaged controller, stock PolicyKit, real TUN interfaces and kernel firewall observations. A release run must pass on both Linux architectures to qualify the full matrix.

**CUSTOM** saves one to eight complete native transport units in application → outer-network order. The native compiler retains each unit’s fixed protocol pieces and both traffic lanes, joins only its physical lower roots to the next unit, and proves the resulting single-VPN path and selected DNS before reporting Connected. WireGuard/AWG, PQ, proxy/REALITY/Naive, split and MAX units use their captured node credentials. Reusing a packet client/server key pair or a Rosenpass client identity, a broken carrier, or an unsafe captured MTU fails with a reason; there is no reordered or simplified fallback.

Saved presets and connection profiles retain the exact `custom_transports` sequence; source hashes include all captured unit assets and policy. Existing `custom_layers` presets retain their earlier required-property catalog selection behavior. REALITY, Vision, TLS, PQ and other protocol-internal properties remain inside their native units.

Ordered CUSTOM runs on one selected AI-Board-VPN node with Multihop off; registered multi-node graphs reject CUSTOM as a member.

## MAX / ALL

MAX modes use validated multi-engine chains and fail closed when their requested branch is not valid. `ALL` keeps mutually exclusive outer transports as separate branches: strongest validated MAX TLS first, then MAX QUIC fallback. It reports any fallback instead of pretending incompatible transports are simultaneously nested.

Native XHTTP separates active streams by default to reduce delays from bulk transfers. PQ, REALITY and FinalMask remain enabled; a profile can explicitly retain the earlier six-connection pool.

## DNS presentation paired with mode truth

The native product surfaces also expose the selected AI-Board-VPN DNS policy rather than reducing DNS to a read-only label:

- Home AdGuard
- Fastest measured resolver
- Custom UDP/TCP
- DNS-over-TLS
- DNS-over-HTTPS
- DNS-over-HTTP/3
- DNS Rescue
- common IPv4 and IPv6 resolver presets

Resolver benchmark values are real **A/AAAA DNS query RTTs measured from the selected home node**, not ICMP ping. Saving a DNS policy is not active-runtime proof; reconnect/session proof remains authoritative.

## Paired packet modes in ordered Local routes

An ordered Local route can use `wg`, `awg2-fast` or `awg2-strong` for each of two to eight paired nodes, including the final node. Every Start Layer must be Off. Each packet interface must fit the preceding hop's configured MTU after its protocol overhead. Timing a replacement preserves the exact final mode. A connected route keeps its selected path active. A dormant profile or complete unsaved draft can prove its retained prefix with application traffic and DNS closed, even when the saved final is offline. The benchmark opens fifty fresh private-agent challenge streams through one independently keyed candidate device. Save creates a separately named profile for a future connection.

## DAITA-like / Jumbo / SOCKS5

- **DAITA-like traffic padding:** bounded AI-Board-VPN cover traffic; not exact Mullvad DAITA/Maybenot.
- **Jumbo TUN:** advanced option for compatible TUN/proxy paths; Internet traffic still follows real path MTU constraints.
- **TCP SOCKS5 utility:** an optional local proxy at `127.0.0.1:1080` alongside the full VPN, using the same paired node and selected DNS. It requires application split routing and Multihop off. The full VPN retains its UDP support; the utility rejects UDP and special local destinations.

The home server's private LAN/tunnel SOCKS5 service on port `1080` is separate from this client utility. Never forward that service to the WAN.

## I2P web via VPN board

Install the [optional I2P board service](../server/i2p/README.md) first.
In a paired node's settings, enable **I2P web via VPN board** and reconnect.
The selected VPN carries web proxy requests to the board. The board's I2P
router opens `.i2p` sites and sends ordinary websites through the configured
I2P outproxy. The board and the outproxy can see requested public destinations.

Android 10+ and iOS advertise the proxy to apps that use the VPN's HTTP proxy
settings. On macOS, Linux, Windows and older Android, set a dedicated browser profile's HTTP
and HTTPS proxy to `127.0.0.1`, port `4444`. Use the HTTP proxy for HTTPS
requests too. This switch does not install a permanent system proxy.

This option requires a single paired native VPN with per-app routing, the
other Multihop selector and the local SOCKS5 utility off. Only proxy-aware
web traffic goes through I2P. UDP and apps that ignore the proxy keep their
ordinary VPN routing. A connected VPN does not prove I2P readiness.

See `docs/CURRENT-GUIDE.md` for the current logical-mode UX, platform limits, DNS and setup flow.
