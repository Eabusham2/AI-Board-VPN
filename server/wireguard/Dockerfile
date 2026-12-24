FROM golang:1.26.3-bookworm AS go-build
# Latest upstream stable tag 0.0.20250522, authenticated by the Go checksum log.
ARG WIREGUARD_GO_COMMIT=f333402bd9cbe0f3eeb02507bd14e23d7d639280
ARG ROUTER_GSO_PATCH_SHA256=80c48b86a022ec7e08ffc2a01d5ef6a1c8676bfe43a274dc2c1720bbc7dcee4a
ARG ROUTER_QUEUE_PATCH_SHA256=1da47f6675f08ce6bcf51e3dab3c0ad6fb381e85403e462fad6efd17a7438f3e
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
    printf '%s  %s\n' '42953c1f09500b91995b13c8babf72fd691bf28b2a020f9e9277e7bea72a0c69' conn/bind_std.go 'e2867871f4940d44815650c4632ae076d445ab0dd2c6940decfd621e544e4173' conn/udp_pressure_linux.go 'e7d0ac247492fc1958a5ad6063552af9932088abe2161c17016848732a4967e8' conn/udp_pressure_test.go '2bca36643270c00db840fabc7b097a018d93db174659b163a859e685e5926572' conn/bind_std_test.go '0d9b9f8082c94d76a12be1a283668e9c39bdb20f307a62ff37595bf18b95d69a' conn/controlfns_linux.go '1d56b51108733030cbd3b40c7a583c5e2e7ec523471fb2f63f8e17f14743011c' device/device.go '2a70a10d90c87d8b30ffbdba0e01b2ca8b7073b645487f3d0d6303ab5b34349a' device/ordered_queue.go '5240e395c99c744c3daf88c4c5456bf706558fd2ac728b54414308183c1c92d7' device/peer.go '49b72d43e5a2c3faf3571309702cb35a50ef9eefa8b99864f827645bc8b61bfb' device/pools.go '52c8abf2c563a80ab2fd771ffe0a9814779a8c06984cc2e25cdbe55a5fa244cb' device/queue_control.go '831011102213838dd1633f6c645e224e0eca796197ba3a737dc0677a64059e72' device/send.go '3389c0179197a1e2417e35c7fb206618826c18a927c382693d9ed4f47ff84015' device/queued_flows.go '7efc4cc8b836faf7ddd08a5d335ebe0554b2c86eaf479ce917b9ae44cacd5d9d' device/sparse_flow_test.go '4a6cf7bad844c03cef055231ecad8d2e5342b00e606e389b3192289005540395' device/ecn_queue_test.go '90022c43fb6ea6fec020d69bf642c3c156b96771b19fc2315d54d4f906fbfa34' device/receive.go 'a932019ff29ae62eba62beb7b990b2161b9b6adde39448f2cef3fc96ced0700c' device/return_delay.go '73e7004063c62c33df361d6c2dea369fafd5d81d22c7774c56c1afa98bb47bc0' device/return_delay_test.go '123c024d0acd2247a7f04357183e1f978e0cda146018dd494c9fc647054f0b6f' device/max_feedback_test.go | sha256sum -c -; \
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
