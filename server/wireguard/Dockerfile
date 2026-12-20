FROM golang:1.26.3-bookworm AS go-build
# Latest upstream stable tag 0.0.20250522, authenticated by the Go checksum log.
ARG WIREGUARD_GO_COMMIT=f333402bd9cbe0f3eeb02507bd14e23d7d639280
ARG ROUTER_GSO_PATCH_SHA256=80c48b86a022ec7e08ffc2a01d5ef6a1c8676bfe43a274dc2c1720bbc7dcee4a
ARG ROUTER_QUEUE_PATCH_SHA256=2ddc3bc2800e43e8711f70c9bc9e555ebb68e78309aa41d6ffc53efba0cca0b2
COPY server/wireguard/gso-scatter-gather.patch /opt/routervpn-build/gso-scatter-gather.patch
COPY server/wireguard/queue-control.patch /opt/routervpn-build/queue-control.patch
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
RUN set -eux; \
    printf '%s  %s\n' "$ROUTER_GSO_PATCH_SHA256" /opt/routervpn-build/gso-scatter-gather.patch | sha256sum -c -; \
    module=golang.zx2c4.com/wireguard; \
    go mod download -json "$module@$WIREGUARD_GO_COMMIT" > /tmp/wireguard-module.json; \
    grep -F '"Sum": "h1:whnFRlWMcXI9d+ZbWg+4sHnLp52d5yiIPUxMBSt4X9A="' /tmp/wireguard-module.json; \
    wireguard_source=$(go list -m -f '{{.Dir}}' "$module@$WIREGUARD_GO_COMMIT"); \
    mkdir -p /out /src/wireguard; \
    cp -a "$wireguard_source/." /src/wireguard/; \
    chmod -R u+w /src/wireguard; \
    cd /src/wireguard; \
    printf '%s  %s\n' '83d33cf056d7e8335ccde37747994eba0a4d16ef02933f3f1f68378fb97fdc38' conn/bind_std.go 'cd22efe88640e08db42a5ff869736406ac925f53f2f809daf1a161cd2b1d39a4' conn/bind_std_test.go | sha256sum -c -; \
    git apply --check --whitespace=error-all /opt/routervpn-build/gso-scatter-gather.patch; \
    git apply --whitespace=error-all /opt/routervpn-build/gso-scatter-gather.patch; \
    printf '%s  %s\n' 'd196f05467244830e6dc685072604be1aba5864e8cdf9d614c160e7798cf58f6' conn/bind_std.go '23daec25dee527b0d5141619a70ead1a1f56a4b17dad9e5cd4f6ce3a8f67ae3c' conn/bind_std_test.go | sha256sum -c -; \
    printf '%s  %s\n' "$ROUTER_QUEUE_PATCH_SHA256" /opt/routervpn-build/queue-control.patch | sha256sum -c -; \
    printf '%s  %s\n' 'd196f05467244830e6dc685072604be1aba5864e8cdf9d614c160e7798cf58f6' conn/bind_std.go '23daec25dee527b0d5141619a70ead1a1f56a4b17dad9e5cd4f6ce3a8f67ae3c' conn/bind_std_test.go '194191cddd68cf35429f6e0039388c05c438f31ca124b8596bd1a8a6d274d377' conn/controlfns_linux.go '4759b09a3a73388195cd47a629234a9f6f17d597fb09e11f4b2ceac91b884f28' device/device.go 'a9bff8dd63bea1f6f5ca324979b2cf2d60218c27379061b725a87ccbab4f4b92' device/peer.go '06e0e413e926929795a4f27aeb8b6de573b97395d75ed115b54b2566f5b7a160' device/pools.go '9ba682734747200ac835fb9739f1197fd0ff2fb46677d00582627ffabd703e01' device/send.go '707522eca9b239bb85be48ae9755b8e7c09453d3f3e1e993f05cfbc220404e48' device/receive.go | sha256sum -c -; \
    git apply --check --whitespace=error-all /opt/routervpn-build/queue-control.patch; \
    git apply --whitespace=error-all /opt/routervpn-build/queue-control.patch; \
    printf '%s  %s\n' '59dda6aba7d380099b65794f1ab7ceac35c2baa71f93cd243f4f3c22beaad195' conn/bind_std.go '8e4d4113b2012920eafc49c5b0d70fb123c91ee73c5bec8f4a8a085e516d751f' conn/udp_pressure_linux.go '6670abc6997fd4ef60207295745506122dd350dc00173611e8b3ad1581f962a4' conn/udp_pressure_test.go '2bca36643270c00db840fabc7b097a018d93db174659b163a859e685e5926572' conn/bind_std_test.go '0d9b9f8082c94d76a12be1a283668e9c39bdb20f307a62ff37595bf18b95d69a' conn/controlfns_linux.go '1d56b51108733030cbd3b40c7a583c5e2e7ec523471fb2f63f8e17f14743011c' device/device.go '2a70a10d90c87d8b30ffbdba0e01b2ca8b7073b645487f3d0d6303ab5b34349a' device/ordered_queue.go '5240e395c99c744c3daf88c4c5456bf706558fd2ac728b54414308183c1c92d7' device/peer.go '49b72d43e5a2c3faf3571309702cb35a50ef9eefa8b99864f827645bc8b61bfb' device/pools.go '22dc7bf5c4d225ab055fbffae872a0c2a3e17eb1dcd239b3a3c60e2170dee71e' device/queue_control.go '831011102213838dd1633f6c645e224e0eca796197ba3a737dc0677a64059e72' device/send.go '3389c0179197a1e2417e35c7fb206618826c18a927c382693d9ed4f47ff84015' device/queued_flows.go '7efc4cc8b836faf7ddd08a5d335ebe0554b2c86eaf479ce917b9ae44cacd5d9d' device/sparse_flow_test.go 'a26a51beb700e7a45ef52a29c587868a8bb3aaa07430ff902faeb76a7526f332' device/ecn_queue_test.go 'ce7e1bc6a10c2432d15ef6e3896ea49c139cce581a12c3bb087fce1ce8ed1e89' device/receive.go '56a9b3a916e6e5a180776f3464fe2559566aa6f0892ea3d91be7d4954d9641eb' device/return_delay.go '048ff5e1cc36dee3d4c16812130de750849546fc55b43b9a755948306febd23f' device/return_delay_test.go '123c024d0acd2247a7f04357183e1f978e0cda146018dd494c9fc647054f0b6f' device/max_feedback_test.go | sha256sum -c -; \
    go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o /out/wireguard-go .; \
    go mod verify

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash iproute2 iptables nftables wireguard-tools ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go-build /out/wireguard-go /usr/local/bin/wireguard-go
COPY modes/linux-quick-up.sh /usr/local/libexec/router-vpn-quick-up
COPY server/wireguard/entrypoint.sh /entrypoint.sh
RUN /bin/bash -n /usr/local/libexec/router-vpn-quick-up \
 && grep -Fqx '# ~~ function override insertion point ~~' /usr/bin/wg-quick \
 && chmod +x /usr/local/libexec/router-vpn-quick-up /entrypoint.sh \
 && /bin/bash -n /entrypoint.sh \
 && command -v wireguard-go >/dev/null \
 && command -v iptables-legacy >/dev/null \
 && command -v ip6tables-legacy >/dev/null
ENTRYPOINT ["/entrypoint.sh"]
