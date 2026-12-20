# Shared mobile MTU controller

## Implementation status

The shared controller is connected to the process-owned Libbox TUN path on
Android and iOS/iPadOS. Android and Apple hosts provide tunnel ownership,
Retest controls, session IPC and comparison leases. Native Go core preparation
is pinned and exercised on Linux and macOS. This README describes the shared
component for contributors; [installation](../../docs/INSTALL-PORTAINER.md)
and [platform status](../../docs/CURRENT-STATUS.md) cover the complete product.
Source integration does not establish physical-device acceptance.

`AndroidMTUSession` and `RouterVPNMTUSession` provide captured session, physical
path and reader identities, actual MTU readback, a TUN-reader-only transaction,
and sockets explicitly bound to that OS VPN. The native bridge replaces only
the captured inbound. It does not restart the Box, rekey the encrypted tunnel,
change DNS, or use an ambient/default-network probe fallback.

Auto-MTU activation follows selected-node path proof. Manual/Jumbo settings do
not silently enter the optimizer. Retest and Cancel are session/request bound.
Speed Lab, hop measurements and SMART AUTO comparisons hold/drain adaptive MTU
work, including temporary replacement sessions. UI completion requires fresh
packet and transfer evidence rather than a stored number or a cache hit.

Apple WG and both native AWG variants select their Libbox endpoint owner for
Auto-MTU, preserving the exact transport and imported peer bytes. The raw
WireGuardKit path remains available for nonadaptive fixed/manual/default MTU;
a stale raw Auto-MTU handoff is rejected rather than silently ignored. Supported native graphs, actual
packaged-app compilation and physical-device acceptance remain separate gates.

## Controller behavior

Before mutation, the controller proves the selected private node through the
supplied interface. It considers at most five sizes inside the captured native
packet envelope. Each candidate is applied and read back, then tested using six
authenticated bidirectional datagrams and actual 256 KiB private transfers in
both directions. Failed, truncated, wrong-node, blind-echo and stale-path results
cannot win. Cached sizes are only suggestions and must be measured again.

Automatic selection requires more than a five-percent combined upload/download rate gain
and no more than 0.2 ms additional median packet RTT relative to the original
baseline. The RTT allowance does not accumulate across successive candidates.
These bounds are selection rules for observed samples, not guarantees about
future network latency or throughput.

**Test best MTU** runs a fresh comparison on the connected configuration.
The manual test includes the current size and the exact packet ceiling, then
samples inside that range. It ranks successful transfers by the harmonic
mean of upload and download rates. Among sizes within 3% of the fastest,
it chooses the smallest sum of idle and loaded latency. It uses the higher
of the measured upload and download medians. If neither transfer contained
a complete latency probe, it tries a separate 1 MiB download on the same
captured path. A missing loaded sample cannot win.

The desktop packet helper uses the same ranking rule with its aggregate
bidirectional UDP rate and the median of complete bursts' mean round trips.
The helper may test up to 16 sizes. When the original graph cannot establish
a higher ceiling, it stays at or below the active interface size.

The winner is applied and proved again before a compare-and-swap cache write.
Failed application, readback or persistence restores the pre-test MTU only while
the same owner and path remain active. Explicit cancellation restores that
snapshot; Stop, a replaced connection or a changed physical path must not be
undone by rollback. Fixed MTU and Jumbo do not silently enter the optimizer.

The cache contains only a path/configuration hash, MTU and measurement timestamp,
with a 64-entry bound and 24-hour suggestion lifetime. It never stores private
credentials or reuses old rates as fresh measurements.

## Test scope

`go test -race ./internal/mobilemtu ./internal/hopmeasure ./internal/mtuprobe`
executes the production controller, validators, cache, authentication and
transfer measurement code. Tests exchange real local HTTP payloads and
authenticated datagrams but double OS ownership/application boundaries.

`native-mtu-integration.yml` prepares the exact native core and executes its
manager, bridge and shared controller with race detection on Linux and macOS.
`mtu-contract.yml` executes the shipping Java and Swift ownership, IPC, lease,
readback and evidence-validation implementations against platform boundary
doubles; negative controls must still fail. Build-all and the Apple compile
smoke separately compile actual SDK applications and embedded native engines.

None of those substitute for real-phone routing, leak, cancellation,
Wi-Fi/cellular transition, reconnect, signed installation or off-LAN tests.
No new device-validation claim is made by this source integration.
