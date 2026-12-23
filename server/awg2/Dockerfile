FROM golang:1.26.3-bookworm AS go-build
ARG AWG_GO_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG ROUTER_GSO_PATCH_SHA256=80c48b86a022ec7e08ffc2a01d5ef6a1c8676bfe43a274dc2c1720bbc7dcee4a
ARG ROUTER_QUEUE_PATCH_SHA256=958bbc8d7879743be25d78da184ec09b656185a9358b26763004bbe0c25dc7e4
ARG AWG_GO_SHA256=e33d8a62928222592df23b75356d79e0ea6b590943cbe3a4cfcdf9c357bb416e
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl gzip tar gcc libc6-dev python3 \
 && rm -rf /var/lib/apt/lists/*
COPY deploy/prepare-amnezia-timers.py deploy/prepare-server-amnezia-timers.py /opt/routervpn-build/deploy/
COPY server/wireguard/gso-scatter-gather.patch /opt/routervpn-build/gso-scatter-gather.patch
COPY server/awg2/queue-control.patch /opt/routervpn-build/queue-control.patch
COPY mobile/amneziatimers/timers_test.go.tmpl /opt/routervpn-build/mobile/amneziatimers/timers_test.go.tmpl
WORKDIR /src/amneziawg-go
RUN set -eux; \
    printf '%s  %s\n' "$ROUTER_GSO_PATCH_SHA256" /opt/routervpn-build/gso-scatter-gather.patch | sha256sum -c -; \
    mkdir -p /out; \
    fetch_tar() { \
      out="$1"; shift; \
      for url in "$@"; do \
        if curl -fL --retry 5 --retry-all-errors --retry-delay 2 "$url" -o "$out"; then return 0; fi; \
      done; \
      return 1; \
    }; \
    fetch_tar /tmp/amneziawg-go.tar.gz \
      "https://codeload.github.com/amnezia-vpn/amneziawg-go/tar.gz/${AWG_GO_COMMIT}" \
      "https://github.com/amnezia-vpn/amneziawg-go/archive/${AWG_GO_COMMIT}.tar.gz"; \
    printf '%s  %s\n' "$AWG_GO_SHA256" /tmp/amneziawg-go.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/amneziawg-go.tar.gz -C /src/amneziawg-go --strip-components=1; \
    rm -f /tmp/amneziawg-go.tar.gz; \
    python3 /opt/routervpn-build/deploy/prepare-server-amnezia-timers.py /src/amneziawg-go --revision "${AWG_GO_COMMIT}"; \
    go mod download; \
    go mod verify; \
    go test -race -count=1 -timeout=30s ./device -run '^TestRouterVPNAmneziaTimer'; \
    python3 /opt/routervpn-build/deploy/prepare-server-amnezia-timers.py /src/amneziawg-go --revision "${AWG_GO_COMMIT}" --verify; \
    printf '%s  %s\n' '8ececedf43366e3b5d7417ca0ce627636e1d0572438a736283f22573a9f36f6a' conn/bind_std.go 'cd22efe88640e08db42a5ff869736406ac925f53f2f809daf1a161cd2b1d39a4' conn/bind_std_test.go | sha256sum -c -; \
    git apply --check --whitespace=error-all /opt/routervpn-build/gso-scatter-gather.patch; \
    git apply --whitespace=error-all /opt/routervpn-build/gso-scatter-gather.patch; \
    printf '%s  %s\n' '37af0c30998dadd9150f85c36daad5f2c1d4bc390a5c6741df6c99b2ef5abc57' conn/bind_std.go '23daec25dee527b0d5141619a70ead1a1f56a4b17dad9e5cd4f6ce3a8f67ae3c' conn/bind_std_test.go | sha256sum -c -; \
    printf '%s  %s\n' "$ROUTER_QUEUE_PATCH_SHA256" /opt/routervpn-build/queue-control.patch | sha256sum -c -; \
    printf '%s  %s\n' '37af0c30998dadd9150f85c36daad5f2c1d4bc390a5c6741df6c99b2ef5abc57' conn/bind_std.go '194191cddd68cf35429f6e0039388c05c438f31ca124b8596bd1a8a6d274d377' conn/controlfns_linux.go '243b9ea5df98e90baa431bd0253f53732cf9533f567226f3217a9975867a4922' device/device.go 'f5ff3a404559e8907a870e082154111b97467716c15650697fee41633263006d' device/peer.go '06e0e413e926929795a4f27aeb8b6de573b97395d75ed115b54b2566f5b7a160' device/pools.go '7c6fc340ca7d3fbc5fb60dde0a3921505b12d37078218eb886b02d60f6cbafdc' device/receive.go '20760f1900994a5c864e4097f82774843a166697625eea6799a990626c57c89e' device/send.go 'fa4720ae38b553fab05b65a014ebd5431f754400181e7e705ea129e6a5426070' device/channels.go | sha256sum -c -; \
    git apply --check --whitespace=error-all /opt/routervpn-build/queue-control.patch; \
    git apply --whitespace=error-all /opt/routervpn-build/queue-control.patch; \
    printf '%s  %s\n' '2689056bad36038dd5414ba961e8428a8ddaea8d3de31811f940ebe027cd97cc' conn/bind_std.go 'd02808eb2faaa0c5d25c300491e38deeb1da23174789763f4ecb991760667441' conn/ready_receive_test.go 'fe9f21839eed6d78b8a8109aa9b179682e6ecb7de334644e0dd0e0683275da48' conn/udp_pressure_linux.go '6670abc6997fd4ef60207295745506122dd350dc00173611e8b3ad1581f962a4' conn/udp_pressure_test.go '0d9b9f8082c94d76a12be1a283668e9c39bdb20f307a62ff37595bf18b95d69a' conn/controlfns_linux.go 'f4fb66d9368709166e5d5774d8da4ffa4f9c69ac7e5cb812eb50f6d97d1bd3fc' device/device.go '2a70a10d90c87d8b30ffbdba0e01b2ca8b7073b645487f3d0d6303ab5b34349a' device/ordered_queue.go '2c035cf3b60db4c0b3ed6a827fb939527ff38daa8b103eacafb6bb1f9f1e7f94' device/peer.go '49b72d43e5a2c3faf3571309702cb35a50ef9eefa8b99864f827645bc8b61bfb' device/pools.go '24048d1fab056b719ec286831482ce651601750057cde8fbb829880f73e19c7b' device/queue_control.go '8078dc9d62cc05c7fd67fad0903a026114b74aa811ce37c6159af76464f4f556' device/receive.go '425d0d65e9e3759f4cdc094e05e69ade5818a15e2588e34d9ceff89287fe18e4' device/send.go '3389c0179197a1e2417e35c7fb206618826c18a927c382693d9ed4f47ff84015' device/queued_flows.go '4792d9c4c7ae5cc80882d946fef2eaa2891c213b0040b42b9b0d10a0fdc8ff71' device/sparse_flow_test.go 'f05e0835a186f0df05bcee47d054140d8c9c7f3adae76ba0ee5bab101476bb8e' device/channels.go '17c0c110e6eb71017790ef44a879a7f9fa5b01fb9335c0f12ab55a8972cbd6ef' device/ecn_queue_test.go '1c2701a4d67b851617349b859da9d55f7dcd1c16dd809bb8c80da4a70c497c94' device/idle_encryption_test.go '234de6b571af2275ab42acaea07746d97bdd4efa41dec17ba087b95dfcf6eaaf' device/parallel_packets_test.go 'a932019ff29ae62eba62beb7b990b2161b9b6adde39448f2cef3fc96ced0700c' device/return_delay.go '73e7004063c62c33df361d6c2dea369fafd5d81d22c7774c56c1afa98bb47bc0' device/return_delay_test.go 'eed09f2a01d3fef180921cafa6dc4a9983a1553201fdfe7197f8986b2fa6c7b2' device/max_feedback_test.go | sha256sum -c -; \
    CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -v -o /out/amneziawg-go .

FROM debian:bookworm AS tools-build
ARG AWGTOOLS_COMMIT=ee0f0a9aa34ff0a0da4b3433b9512781cfe02843
ARG AWGTOOLS_SHA256=22438f231d39ea27e4bdc69707ec3103357f3cecc9ad3eecba18a61e5b39c9b9
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl gzip tar make gcc libc6-dev pkg-config linux-libc-dev \
 && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    mkdir -p /src/amneziawg-tools; \
    fetch_tar() { \
      out="$1"; shift; \
      for url in "$@"; do \
        if curl -fL --retry 5 --retry-all-errors --retry-delay 2 "$url" -o "$out"; then return 0; fi; \
      done; \
      return 1; \
    }; \
    fetch_tar /tmp/amneziawg-tools.tar.gz \
      "https://codeload.github.com/amnezia-vpn/amneziawg-tools/tar.gz/${AWGTOOLS_COMMIT}" \
      "https://github.com/amnezia-vpn/amneziawg-tools/archive/${AWGTOOLS_COMMIT}.tar.gz"; \
    printf '%s  %s\n' "$AWGTOOLS_SHA256" /tmp/amneziawg-tools.tar.gz | sha256sum -c -; \
    tar -xzf /tmp/amneziawg-tools.tar.gz -C /src/amneziawg-tools --strip-components=1; \
    rm -f /tmp/amneziawg-tools.tar.gz; \
    make -C /src/amneziawg-tools/src

FROM debian:bookworm-slim
RUN apt-get -o Acquire::Retries=5 update \
 && apt-get -o Acquire::Retries=5 install -y --no-install-recommends bash iproute2 iptables nftables openresolv procps ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=go-build /out/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=tools-build /src/amneziawg-tools/src/wg /usr/bin/awg
COPY --from=tools-build /src/amneziawg-tools/src/wg-quick/linux.bash /usr/bin/awg-quick
COPY modes/linux-quick-up.sh /usr/local/libexec/router-vpn-quick-up
COPY server/awg2/entrypoint.sh /entrypoint.sh
RUN /bin/bash -n /usr/local/libexec/router-vpn-quick-up \
 && grep -Fqx '# ~~ function override insertion point ~~' /usr/bin/awg-quick \
 && chmod +x /usr/local/libexec/router-vpn-quick-up /entrypoint.sh /usr/bin/awg /usr/bin/awg-quick \
 && /bin/bash -n /entrypoint.sh \
 && command -v iptables-legacy >/dev/null \
 && command -v ip6tables-legacy >/dev/null
ENTRYPOINT ["/entrypoint.sh"]
