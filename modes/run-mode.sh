#!/usr/bin/env bash
set -euo pipefail
MODE=${1:?mode}
ROOT=${HOMEVPN_ROOT:-/opt/router-vpn-client}
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/profile-id.sh"
PROFILE_ID=$(homevpn_profile_id)
export HOMEVPN_PROFILE_ID="$PROFILE_ID"
RUN="$ROOT/run"
ENDPOINT=${HOMEVPN_ENDPOINT:?Choose a router backend in the app first}

# Build one complete private per-session profile tree before the launcher can
# consume it. The helper rejects symlink/non-regular generated inputs, rewrites
# endpoint/certificate paths in staging, fsyncs files, and atomically adopts the
# directory while restoring the prior complete tree if adoption fails.
CONF=$(python3 "$SCRIPT_DIR/prepare-runtime-profile.py" "$ROOT" "$PROFILE_ID" "$MODE" "$ENDPOINT")
python3 "$SCRIPT_DIR/runtime-pids.py" init "$ROOT" "$MODE"

export HOMEVPN_MODE="$MODE"
export HOMEVPN_MTU=${HOMEVPN_MTU:-1380}
mtu_source=''
if [[ $MODE == wg && $(uname -s) == Linux ]]; then
  mtu_source=$(python3 "$SCRIPT_DIR/mtu-policy.py" apply "$CONF" --wg-source)
else
  python3 "$SCRIPT_DIR/mtu-policy.py" apply "$CONF"
fi
python3 "$SCRIPT_DIR/start-layer.py" prepare "$ROOT" "$PROFILE_ID" "$MODE" "$CONF" "$ENDPOINT" >/dev/null
# shellcheck disable=SC2046
eval "$(python3 "$SCRIPT_DIR/start-layer.py" env "$CONF/start-layer.json")"
export HOMEVPN_START_LAYER HOMEVPN_START_LAYER_XOR HOMEVPN_START_LAYER_KEY_CONFIG HOMEVPN_START_LAYER_RELAY_LISTEN HOMEVPN_START_LAYER_RELAY_TARGET
"$SCRIPT_DIR/check-mode.sh" "$MODE" >/dev/null
# Capture must fail before inherited DNS settings can reach a runtime.
DNS_POLICY_ENV=$(python3 "$SCRIPT_DIR/dns-policy.py" env)
eval "$DNS_POLICY_ENV"
unset DNS_POLICY_ENV
export HOMEVPN_DNS_MODE HOMEVPN_DNS_PROTOCOL HOMEVPN_DNS_HOST HOMEVPN_DNS_PORT HOMEVPN_DNS_SERVER_NAME HOMEVPN_DNS_PATH

LAST_BG_PID=''
start_bg(){ "$@" >>"$RUN/$MODE.log" 2>&1 & LAST_BG_PID=$!; python3 "$SCRIPT_DIR/runtime-pids.py" record "$ROOT" "$MODE" "$LAST_BG_PID"; }
set_dns_hint(){ python3 "$SCRIPT_DIR/runtime-config.py" dns-hint "$ROOT" "$RUN/dns.txt" "$HOMEVPN_DNS_MODE" "$HOMEVPN_DNS_PROTOCOL" "$HOMEVPN_DNS_HOST" "$HOMEVPN_DNS_PORT" "$HOMEVPN_DNS_SERVER_NAME" "$HOMEVPN_DNS_PATH"; }
set_dns_hint
socks_only(){ [[ ${HOMEVPN_SOCKS:-false} == true ]]; }
dns_binary(){ if command -v router-vpn-dns >/dev/null 2>&1; then command -v router-vpn-dns; return; fi; if [[ -x "$ROOT/router-vpn-dns" ]]; then printf '%s\n' "$ROOT/router-vpn-dns"; return; fi; echo 'router-vpn-dns is missing; reinstall the current client bundle' >&2; return 1; }
start_layer_binary(){ if command -v router-vpn-start-layer-relay >/dev/null 2>&1; then command -v router-vpn-start-layer-relay; return; fi; if [[ -x "$ROOT/router-vpn-start-layer-relay" ]]; then printf '%s\n' "$ROOT/router-vpn-start-layer-relay"; return; fi; echo 'router-vpn-start-layer-relay is missing; reinstall the current client bundle' >&2; return 1; }
start_start_layer_relay(){
  [[ ${HOMEVPN_START_LAYER_XOR:-0} == 1 ]] || return 0
  [[ -n ${HOMEVPN_START_LAYER_RELAY_LISTEN:-} && -n ${HOMEVPN_START_LAYER_RELAY_TARGET:-} && -n ${HOMEVPN_START_LAYER_KEY_CONFIG:-} ]] || { echo 'AES+XOR start layer is missing relay ownership metadata' >&2; return 1; }
  local bin pid
  bin=$(start_layer_binary)
  start_bg "$bin" --mode client --listen "$HOMEVPN_START_LAYER_RELAY_LISTEN" --target "$HOMEVPN_START_LAYER_RELAY_TARGET" --key-config "$HOMEVPN_START_LAYER_KEY_CONFIG"
  pid=$LAST_BG_PID
  sleep 0.2
  kill -0 "$pid" >/dev/null 2>&1 || { echo 'AES ciphertext whitening relay failed to start' >&2; return 1; }
}
patch_kernel_dns(){ python3 "$SCRIPT_DIR/runtime-config.py" patch-kernel-dns "$ROOT" "$1"; }
start_dns_proxy(){ local bin pid; bin=$(dns_binary); sudo env HOMEVPN_DNS_PROTOCOL="$HOMEVPN_DNS_PROTOCOL" HOMEVPN_DNS_HOST="$HOMEVPN_DNS_HOST" HOMEVPN_DNS_PORT="$HOMEVPN_DNS_PORT" HOMEVPN_DNS_SERVER_NAME="$HOMEVPN_DNS_SERVER_NAME" HOMEVPN_DNS_PATH="$HOMEVPN_DNS_PATH" "$bin" --listen 127.0.0.1:53 >>"$RUN/$MODE-dns.log" 2>&1 & pid=$!; python3 "$SCRIPT_DIR/runtime-pids.py" record "$ROOT" "$MODE" "$pid"; sleep 0.2; kill -0 "$pid" >/dev/null 2>&1 || { echo 'DNS proxy failed to start' >&2; return 1; }; }
make_local_socks_chain(){ local out="$RUN/local-socks-chain.json"; python3 "$SCRIPT_DIR/runtime-config.py" local-socks "$ROOT" "$out" "${HOMEVPN_SOCKS_HOST:-10.77.0.1}" "${HOMEVPN_SOCKS_PORT:-1080}"; printf '%s' "$out"; }
# wg-quick can fall back to a userspace TUN. Require a kernel WireGuard
# link and retain its index so readback cannot accept a replacement device.
kernel_wg_link() {
  ip -j -d link show dev "$1" | python3 -c '
import json, sys
try:
    rows = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
    sys.exit(1)
row = rows[0]
info = row.get("linkinfo")
index, mtu = row.get("ifindex"), row.get("mtu")
if (row.get("ifname") != sys.argv[1] or not isinstance(info, dict)
        or info.get("info_kind") != "wireguard" or type(index) is not int
        or index <= 0 or type(mtu) is not int or mtu <= 0):
    sys.exit(1)
print(f"{index}:{mtu}")
' "$1"
}

apply_linux_wg_default() {
  local iface before after
  [[ $mtu_source == default ]] || return 0
  case "$1" in
    "$CONF/wg.conf") iface=wg ;;
    "$CONF/wg-socks.conf") iface=wg-socks ;;
    *) return 0 ;;
  esac
  before=$(kernel_wg_link "$iface") || return 0
  (( ${before#*:} > 1320 )) || return 0
  sudo ip link set dev "$iface" mtu 1320
  if ! after=$(kernel_wg_link "$iface") || [[ $after != "${before%%:*}:1320" ]]; then
    echo "WireGuard kernel client MTU readback failed for $iface" >&2
    return 1
  fi
  echo 'WireGuard kernel client MTU 1320' >&2
}

run_kernel_tunnel() {
  local tool=$1 cfg=$2 down proxy_cfg
  socks_only && cfg=$3
  if ! socks_only; then patch_kernel_dns "$cfg"; fi
  # Keep the original launcher for other platforms and incompatible quick scripts.
  local choice=${ROUTER_VPN_WG_BACKEND:-auto}
  if [[ "$tool" == awg-quick ]]; then choice=${ROUTER_VPN_AWG_BACKEND:-auto}; fi
  case "$choice" in
    auto)
      if [[ $(uname -s) == Linux && -f "$SCRIPT_DIR/linux-quick-up.sh" && -r /proc/sys/net/ipv4/tcp_ecn ]] &&
         [[ $(cat /proc/sys/net/ipv4/tcp_ecn 2>/dev/null) == 2 ]] &&
         grep -Fqx '# ~~ function override insertion point ~~' "$(command -v "$tool")" 2>/dev/null; then
        sudo /bin/bash "$SCRIPT_DIR/linux-quick-up.sh" "$tool" "$choice" "$cfg" --client
      else
        sudo "$tool" up "$cfg"
      fi ;;
    kernel|go)
      [[ $(uname -s) == Linux ]] || { echo 'Explicit tunnel backends require Linux.' >&2; exit 2; }
      sudo /bin/bash "$SCRIPT_DIR/linux-quick-up.sh" "$tool" "$choice" "$cfg" --client ;;
    *) echo 'Tunnel backend must be auto, kernel or go.' >&2; exit 2 ;;
  esac
  # EXIT also runs after this function returns and its locals are gone.
  printf -v down 'sudo %q down %q >/dev/null 2>&1 || true' "$tool" "$cfg"
  trap "$down" EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  apply_linux_wg_default "$cfg"
  if socks_only; then
    proxy_cfg=$(make_local_socks_chain)
    sudo sing-box run -c "$proxy_cfg"
    return
  fi
  start_dns_proxy
  while sleep 3600; do :; done
}
run_sing_box(){ local cfg="$CONF/sing-box.json"; local tmp="$RUN/$MODE-sing-box.json"; python3 "$SCRIPT_DIR/dns-policy.py" patch-sing "$cfg"; if [[ ${HOMEVPN_SOCKS:-false} == true || ${HOMEVPN_JUMBO:-false} == true ]]; then local variant=jumbo; [[ ${HOMEVPN_SOCKS:-false} == true ]] && variant=socks; python3 "$SCRIPT_DIR/runtime-config.py" sing-variant "$ROOT" "$cfg" "$tmp" "$variant"; cfg="$tmp"; fi; sing-box check -D "$CONF" -c "$cfg" >/dev/null; exec sudo sing-box run -D "$CONF" -c "$cfg"; }
run_xray_tun(){ source "$SCRIPT_DIR/xray-runtime.sh"; start_bg sudo "$XRAY_BIN" run -c "$CONF/xray.json"; local pid=$LAST_BG_PID; sleep 1; kill -0 "$pid" >/dev/null 2>&1 || { echo 'Xray REALITY process failed to start' >&2; exit 1; }; run_sing_box; }

start_start_layer_relay

case "$MODE" in
  wg) run_kernel_tunnel wg-quick "$CONF/wg.conf" "$CONF/wg-socks.conf" ;;
  awg2-fast|awg2-strong) run_kernel_tunnel awg-quick "$CONF/awg.conf" "$CONF/awg-socks.conf" ;;
  wg-pq|awg2-pq) exec bash "$SCRIPT_DIR/run-pq.sh" "$MODE" "$CONF" ;;
  hysteria2|shadowsocks|naive-h2|naive-h3) run_sing_box ;;
  reality-vision|reality-pq-vision) run_xray_tun ;;
  ss-v2ray) python3 "$SCRIPT_DIR/dns-policy.py" patch-sing "$CONF/sing-box.json"; exec bash "$SCRIPT_DIR/run-ss-v2ray.sh" "$CONF" ;;
  reality-xhttp) exec bash "$SCRIPT_DIR/run-xhttp.sh" ;;
  max-tls-wg|max-quic-wg|max-tls-awg|max-quic-awg) exec bash "$SCRIPT_DIR/run-max.sh" "$MODE" ;;
  all) exec bash "$SCRIPT_DIR/run-all.sh" ;;
  *) echo "unknown mode: $MODE" >&2; exit 2 ;;
esac
