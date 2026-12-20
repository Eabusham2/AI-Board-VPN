# Optional I2P web service

This separate board stack provides a shared I2P router for the paired VPN
clients. It defaults to off. A new client build and the board stack are both
required. The app checkbox controls a device's access, while the stack continues
running on the board for other clients.

## Install on the board

1. Check that the VPN board owns `10.77.0.1` and that TCP ports
   `10.77.0.1:4444` and `127.0.0.1:24444` are unused. The standard WG and
   AWG peer networks are `10.77.0.0/24` and `10.78.0.0/24`. Leave the WAN
   port forwards unchanged.
2. In Portainer on that board, add a **separate** standalone Docker stack
   named `router-vpn-i2p`. Upload [compose.yaml](compose.yaml).
3. Set the stack environment variable `I2P_OUTPROXY` to a trusted HTTP
   outproxy's lowercase `.i2p` hostname, without a scheme, path, port or
   credentials. Consult the operator for its current address and policies.
   No outproxy is preselected. Deploy the stack.
4. Check that both services remain up. Allow the router to bootstrap.
   A running container alone does not establish a working I2P path.

The stack uses [i2pd](https://docs.i2pd.website/en/latest/user-guide/configuration/)
and a TCP forwarder bound to the board's VPN address. Its HTTP proxy is
published only on board loopback. The VPN-facing forwarder accepts the
two listed source networks. Restrict access to trusted VPN users. Anyone
with access to the board or the proxy can share that router's identity.

## Connect and verify

Enable **I2P web via VPN board** on a paired node and reconnect. This adds
I2P after the selected VPN. Keep the separate VPN Multihop, local SOCKS5
and per-app routing controls off. On Android 10+ and iOS, use an app that
honors the VPN web proxy. For desktop browsers, use a dedicated profile with
HTTP and HTTPS both set to the HTTP proxy `127.0.0.1:4444`. Disable automatic
direct fallback in that profile. Check that no unrelated program owns this
port before use. The [I2P browser guide](https://i2p.net/en/docs/guides/browser-config/)
describes browser configuration.

From a connected desktop client, these example requests test the two routes.
They contact outside services. Replace the destinations with your own if needed.

```sh
curl --noproxy '' --proxy http://127.0.0.1:4444 --max-time 90 --fail http://i2p-projekt.i2p/
curl --noproxy '' --proxy http://127.0.0.1:4444 --max-time 90 --fail https://example.com/
```

Confirm you receive the intended pages. The second request uses the chosen
outproxy. Keep HTTPS certificate verification on. The board sees web
destinations, and the outproxy can read unencrypted public HTTP. Proxy
support does not provide browser fingerprint protection or cover DNS
lookups, UDP, WebRTC or apps that bypass the web proxy.

To disable, close the dedicated browser profile, clear the checkbox and
reconnect. Remove the manual browser proxy before ordinary browsing. The
local listener should disappear. To retire I2P for everyone, stop the
separate stack. Retain its data volume to keep the router identity.
