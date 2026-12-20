FROM golang:1.26.3-bookworm AS go-build
ARG AWG_GO_COMMIT=08fe3d33bbb116be09a6183d02609311b8b0c9e8
ARG ROUTER_GSO_PATCH_SHA256=80c48b86a022ec7e08ffc2a01d5ef6a1c8676bfe43a274dc2c1720bbc7dcee4a
ARG ROUTER_QUEUE_PATCH_SHA256=28c4bfe20b624d4438072ff17e3737590e0598b5d87f528840be0ad58fe9b9cb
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
    printf '%s  %s\n' '20760f1900994a5c864e4097f82774843a166697625eea6799a990626c57c89e' device/send.go 'fa4720ae38b553fab05b65a014ebd5431f754400181e7e705ea129e6a5426070' device/channels.go | sha256sum -c -; \
    git apply --check --whitespace=error-all /opt/routervpn-build/queue-control.patch; \
    git apply --whitespace=error-all /opt/routervpn-build/queue-control.patch; \
    printf '%s  %s\n' '6d40aaae041a19b97fe44f1643e71e780598af32a4eb622bceeb4ac7c24f4b15' device/queue_control.go '0b0704fdc3b108ee7d69afc3a85bbd1d3eba8001f908a7f6838ca9cef19eace8' device/send.go 'd63bc3a92909c2e11f7a43f3e8b6efc8d24ce3347a3b609c03442123d314f7a4' device/queued_flows.go 'f05e0835a186f0df05bcee47d054140d8c9c7f3adae76ba0ee5bab101476bb8e' device/channels.go '4b70c321d4d0af8af609bb896b774a26f86c9aa06367216e20af144f95975835' conn/bind_std.go | sha256sum -c -; \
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
