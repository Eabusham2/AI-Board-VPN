#!/bin/bash
# Run the packaged Linux quick tool with an explicit interface creator.
# Only its documented function override point is used. The installed tool,
# network policy, profile, keys, routes and DNS handling stay with quick.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 3 || ( $# == 4 && ( $4 == --client || $4 == --max-client ) ) ]] || fail 'Usage: linux-quick-up.sh {wg-quick|awg-quick} {auto|kernel|go} CONFIG [--client|--max-client]'
[[ $(uname -s) == Linux && $EUID == 0 ]] || fail 'Linux root context is required.'
case $1 in
  wg-quick) driver=wireguard; tool=wg; engine=wireguard-go ;;
  awg-quick) driver=amneziawg; tool=awg; engine=amneziawg-go ;;
  *) fail 'Unknown tunnel family.' ;;
esac
case $2 in auto|kernel|go) choice=$2 ;; *) fail 'Choose auto, kernel or go.' ;; esac
quick=$(type -P "$1") || fail "Missing $1"
type -P "$tool" >/dev/null || fail "Missing $tool"
[[ $3 == /* && -f $3 ]] || fail 'Expected an absolute tunnel configuration path.'
# Refuse a changed or incompatible quick script before creating an interface.
marker='# ~~ function override insertion point ~~'
body=$(<"$quick")
[[ $body == *"$marker"* && ${body#*"$marker"} != *"$marker"* &&
   $body == *'add_if() {'* && $body == *'cmd_up() {'* &&
   $body == *'cmd ip link add "$INTERFACE" type '"$driver"* &&
   $body == *"trap 'del_if; exit' INT TERM EXIT"* ]] || fail "Unsupported $1 integration point"
# Offer ECN negotiation on this client link only when Linux already
# accepts ECN. Keep the host policy, existing routes and server untouched.
# Match the three route-add statements in the supported quick scripts.
# With older iproute2, retry the original add. Never replace a route.
rvpn_route_add() {
  if [[ ( $# == 7 || ( $# == 9 && $8 == table ) ) &&
        $1 == ip && ( $2 == -4 || $2 == -6 ) && $3 == route && $4 == add &&
        $6 == dev && $7 == "$INTERFACE" && -n ${owned_index:-} &&
        $(cat "/sys/class/net/$INTERFACE/ifindex" 2>/dev/null) == "$owned_index" ]]; then
    if cmd "$@" features ecn; then
      return 0
    fi
  fi
  cmd "$@"
}
# A connected prefix can already cover an explicit MAX peer. In that case
# quick skips route creation. Ask for ECN only on the requested host, and
# only if this client already owns the unmodified address and route.
rvpn_max_host_ecn() {
  [[ -z $TABLE || $TABLE == auto ]] || return 0
  [[ $1 == */32 && -n ${owned_index:-} ]] || return 0
  python3 -I -S -c '
import ipaddress, json, subprocess, sys
from pathlib import Path
dev, index, target = sys.argv[1:4]
def owned():
    return (Path("/sys/class/net") / dev / "ifindex").read_text().strip() == index
def routes(*args):
    return json.loads(subprocess.check_output(["ip", "-j", "-4", "route", *args], stderr=subprocess.DEVNULL))
try:
    peer = ipaddress.IPv4Network(target)
    if peer.prefixlen != 32 or not owned():
        sys.exit(0)
    for text in sys.argv[4:]:
        addr = ipaddress.ip_interface(text)
        if addr.version != 4 or addr.network.prefixlen in (0, 32) or peer.network_address not in addr.network:
            continue
        if peer.network_address in (addr.ip, addr.network.network_address, addr.network.broadcast_address):
            continue
        subnet = str(addr.network)
        link = routes("show", "table", "main", "exact", subnet)
        expected = dict(dst=subnet, dev=dev, protocol="kernel", scope="link", prefsrc=str(addr.ip))
        if len(link) != 1 or link[0] not in (expected, dict(expected, flags=[])):
            continue
        if routes("show", "table", "main", "exact", target):
            continue
        selected = routes("get", str(peer.network_address))
        if len(selected) != 1 or selected[0].get("dev") != dev or selected[0].get("prefsrc") != str(addr.ip):
            continue
        if "gateway" in selected[0] or not owned():
            continue
        subprocess.run(["ip", "-4", "route", "add", target, "dev", dev, "src", str(addr.ip), "features", "ecn"],
                       check=False, stderr=subprocess.DEVNULL)
        break
except (OSError, ValueError, subprocess.SubprocessError):
    pass
' "$INTERFACE" "$owned_index" "$1" "${ADDRESSES[@]}" || return 0
}
if [[ ( ${4:-} == --client || ${4:-} == --max-client ) && -r /proc/sys/net/ipv4/tcp_ecn &&
      $(cat /proc/sys/net/ipv4/tcp_ecn 2>/dev/null) == 2 ]]; then
  route_call='cmd ip $proto route add "$1" dev "$INTERFACE"'
  replacement='rvpn_route_add ip $proto route add "$1" dev "$INTERFACE"'
  body=${body//"$route_call"/"$replacement"}
  if [[ ${4:-} == --max-client ]]; then
    host_call=$'\n\t\tadd_route "$i"\n'
    host_check=$'\n\t\tadd_route "$i"\n\t\trvpn_max_host_ecn "$i"\n'
    body=${body/"$host_call"/"$host_check"}
  fi
fi
# No untrusted config text is inserted in the generated script.
# At this point the original quick tool has already parsed the config.
rvpn_abort() {
  local code=$1
  trap - INT TERM EXIT
  if [[ $(cat "/sys/class/net/$INTERFACE/ifindex" 2>/dev/null) == "$owned_index" ]]; then
    del_if || true
  fi
  exit "$code"
}
add_if() {
  local status=0 actual='' kind_file="/sys/class/net/$INTERFACE/tun_flags"
  # Upstream installs a delete trap before calling add_if. Arm it only
  # after successful creation so a colliding interface is never torn down.
  trap - INT TERM EXIT
  if [[ -e /sys/class/net/$INTERFACE || -S /var/run/$backend_driver/$INTERFACE.sock ]]; then
    die "Tunnel interface or control socket already exists."
  fi
  if [[ $backend_choice != go ]]; then
    if cmd ip link add "$INTERFACE" type "$backend_driver"; then
      actual=kernel
    else
      status=$?
      if [[ $backend_choice == kernel || -d /sys/module/$backend_driver ||
            -e /sys/class/net/$INTERFACE || -S /var/run/$backend_driver/$INTERFACE.sock ]]; then
        echo "$backend_driver kernel interface creation failed ($status)." >&2
        exit "$status"
      fi
    fi
  fi
  if [[ -z $actual ]]; then
    type -P "$backend_go" >/dev/null || die "Missing $backend_go."
    cmd "$backend_go" "$INTERFACE" || exit "$?"
    actual=go
  fi
  owned_index=$(cat "/sys/class/net/$INTERFACE/ifindex") || die 'Created link disappeared.'
  [[ $owned_index =~ ^[1-9][0-9]*$ ]] || die 'Invalid link identity.'
  trap 'rvpn_abort "$?"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if [[ $actual == kernel ]]; then
    [[ ! -e $kind_file ]] || die 'Unexpected TUN interface.'
    ip -j -d link show dev "$INTERFACE" | grep -Eq '"info_kind"[[:space:]]*:[[:space:]]*"'"$backend_driver"'"' ||
      die 'Kernel interface type was not verified.'
  else
    [[ -e $kind_file && -S /var/run/$backend_driver/$INTERFACE.sock ]] ||
      die 'Userspace TUN or control socket was not verified.'
  fi
  backend_actual=$actual
}
# Keep the original setconf semantics. Verify that kernel AWG actually
# accepted the requested obfuscation fields before starting routing.
set_config() {
  cmd "$backend_tool" setconf "$INTERFACE" <(echo "$WG_CONFIG")
  if [[ $backend_driver == amneziawg && $backend_actual == kernel ]]; then
    local requested observed field
    requested=$(printf '%s\n' "$WG_CONFIG" | awg_fields)
    observed=$("$backend_tool" showconf "$INTERFACE" | awg_fields) ||
      die 'Kernel AWG configuration could not be read back.'
    for field in $requested; do
      grep -Fqx -- "$field" <<<"$observed" || die 'Kernel AWG did not preserve a requested field. Select go.'
    done
  fi
  printf 'Router VPN %s interface %s backend=%s requested=%s\n' "$backend_driver" "$INTERFACE" "$backend_actual" "$backend_choice" >&2
}
awg_fields() {
  awk -F= '{ k=tolower($1);gsub(/[[:space:]]/,"",k) }
    k ~ /^(jc|jmin|jmax|s[1-4]|h[1-4])$/ {v=$2;gsub(/[[:space:]]/,"",v);if (v !~ /^[0-9]+(-[0-9]+)?$/) exit 1;print k "=" v}'
}
# Use the root-only runtime directory and pass the config as an argument.
# The temporary file contains program text only.
dir=$(mktemp -d /run/routervpn-quick.XXXXXXXX)
trap 'rm -f -- "$dir/up"; rmdir -- "$dir"' EXIT
{
  printf '%s\n' "${body%%"$marker"*}"
  printf 'readonly backend_driver=%q backend_tool=%q backend_go=%q backend_choice=%q\n' "$driver" "$tool" "$engine" "$choice"
  declare -f add_if set_config awg_fields rvpn_abort rvpn_route_add rvpn_max_host_ecn
  printf '%s\n' "${body#*"$marker"}"
} >"$dir/up"
/bin/bash "$dir/up" up "$3"
