FROM golang:1.26.3-alpine AS start-layer-build
WORKDIR /src
COPY go.mod go.sum ./
COPY internal/directaes ./internal/directaes
COPY cmd/start-layer-relay ./cmd/start-layer-relay
COPY internal/startwhitening ./internal/startwhitening
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-start-layer-relay ./cmd/start-layer-relay \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM rust:1.97.1-bookworm AS overtls-upstream-build
ARG OVERTLS_VERSION=0.3.18
ENV CARGO_TARGET_DIR=/build-target
# Verify the published source before compiling it. Its original lock pins
# Tokio 1.54.0, which was yanked for a race in multithreaded Interval timers.
COPY server/aux-proxies/patches/overtls-tokio-runtime.patch /patches/overtls-tokio-runtime.patch
WORKDIR /src/overtls-production
RUN curl -fsSL --retry 4 "https://static.crates.io/crates/overtls/overtls-${OVERTLS_VERSION}.crate" -o /tmp/overtls.crate \
 && echo "eff87b0b843290b3dfbc436277a22d34359c5e66a857f907c8167bc86e102283  /tmp/overtls.crate" | sha256sum --check - \
 && tar -xzf /tmp/overtls.crate --strip-components=1 \
 && echo "9246126120f30dd6d26d5a551ff552cf97e9f114ed6f84e3d042251cdb1166f4  /patches/overtls-tokio-runtime.patch" | sha256sum --check - \
 && git apply --check /patches/overtls-tokio-runtime.patch \
 && git apply /patches/overtls-tokio-runtime.patch \
 && echo "d890d1940d29d6b8650257324c508f682ca6cd0c54f753051eaa807090e87257  Cargo.lock" | sha256sum --check - \
 && cargo fetch --locked --target "$(rustc -vV | sed -n 's/^host: //p')"

FROM overtls-upstream-build AS overtls-build
COPY server/aux-proxies/overtls_udp_flows.rs /src/routervpn_udp.rs
COPY server/aux-proxies/patches/overtls-preserve-selected-dns.patch /patches/overtls-preserve-selected-dns.patch
RUN echo "95c0114f8bf45996d3e53c0f66ae623c46057d201d8f308f5f4c7ed15c4b3f58  /patches/overtls-preserve-selected-dns.patch" | sha256sum --check - \
 && git -C /src/overtls-production apply --check /patches/overtls-preserve-selected-dns.patch \
 && git -C /src/overtls-production apply /patches/overtls-preserve-selected-dns.patch \
 && cp /src/routervpn_udp.rs /src/overtls-production/src/routervpn_udp.rs \
 && cargo test --manifest-path /src/overtls-production/Cargo.toml --locked --offline --release --lib same_peer_keeps_simultaneous_clients_separate \
 && cargo install --path /src/overtls-production --locked --offline --force --root /out

FROM debian:bookworm AS ssr-build
ARG SSR_COMMIT=227127c4bc5a6555e0556693d084c96860e75b5e
COPY server/aux-proxies/patches/ssr-stable-obfs-layout.patch /patches/ssr-stable-obfs-layout.patch
COPY server/aux-proxies/patches/ssr-openssl-aes-stream.patch /patches/ssr-openssl-aes-stream.patch
COPY server/aux-proxies/patches/ssr-stream-backpressure.patch /patches/ssr-stream-backpressure.patch
COPY server/aux-proxies/patches/ssr-tcp-nodelay.patch /patches/ssr-tcp-nodelay.patch
COPY server/aux-proxies/patches/ssr-auth-server-cursor.patch /patches/ssr-auth-server-cursor.patch
COPY server/aux-proxies/patches/ssr-auth-hmac-borrowed.patch /patches/ssr-auth-hmac-borrowed.patch
COPY server/aux-proxies/patches/ssr-openssl-stack-hmac.patch /patches/ssr-openssl-stack-hmac.patch
COPY server/aux-proxies/patches/ssr-udp-shutdown.patch /patches/ssr-udp-shutdown.patch
COPY server/aux-proxies/patches/ssr-ordered-download.patch /patches/ssr-ordered-download.patch
COPY server/aux-proxies/patches/ssr-owned-ticket.patch /patches/ssr-owned-ticket.patch
COPY server/aux-proxies/patches/ssr-board-cores.patch /patches/ssr-board-cores.patch
COPY server/aux-proxies/test-ssr-obfs-abi.sh /tests/test-ssr-obfs-abi.sh
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential autoconf automake cmake git libtool pkg-config ca-certificates libssl-dev \
 && rm -rf /var/lib/apt/lists/* \
 && git init /src/ssr \
 && git -C /src/ssr remote add origin https://github.com/ShadowsocksR-Live/shadowsocksr-native.git \
 && git -C /src/ssr fetch --depth 1 origin "${SSR_COMMIT}" \
 && git -C /src/ssr checkout --detach FETCH_HEAD \
 && test "$(git -C /src/ssr rev-parse HEAD)" = "${SSR_COMMIT}" \
 && git -C /src/ssr submodule update --init --recursive --depth 1 \
 && echo "245edf8e21b2dd9d3dda4a5270b2f74a19081212fe1f92162760903bf84b6820  /patches/ssr-stable-obfs-layout.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-stable-obfs-layout.patch \
 && git -C /src/ssr apply /patches/ssr-stable-obfs-layout.patch \
 && echo "f7e8488af35b19a7c5a287b941d9f0a07a339d171049eaead5b5a27f22c6947e  /patches/ssr-openssl-aes-stream.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-openssl-aes-stream.patch \
 && git -C /src/ssr apply /patches/ssr-openssl-aes-stream.patch \
 && echo "d6e6e913acbe63e76e71ee46fe237f3e47e4fd0152972edabb829aa0aa8e9d49  /patches/ssr-stream-backpressure.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-stream-backpressure.patch \
 && git -C /src/ssr apply /patches/ssr-stream-backpressure.patch \
 && echo "5d548793819c6c1b6f80282ef121a05437df345e06b84ab79485a35c5db1c07b  /patches/ssr-tcp-nodelay.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-tcp-nodelay.patch \
 && git -C /src/ssr apply /patches/ssr-tcp-nodelay.patch \
 && echo "8bec89d08f16b4f728cc8ce0a9c8ffd3919dd1251cf03c0b204383dd111d61c6  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "18f7a0a25953022119243add64c13ee6fb318e522b8045cd553ed0480da02db6  /patches/ssr-auth-server-cursor.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-auth-server-cursor.patch \
 && git -C /src/ssr apply /patches/ssr-auth-server-cursor.patch \
 && echo "01f8422cf390db4a13541dabe34fad259a395ae7ee0e373d0012fbbb60dc0fe1  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "3a70a1dec356a6b8e7dd47d3bc7324e5e2f68981c4dfb1ca1c596511314c559e  /src/ssr/src/encrypt.c" | sha256sum --check - \
 && echo "7d49ab22906e98fd65892b6417fa7b1a6c8d48cd29fa3f07da9a21cceb2dfd24  /src/ssr/src/encrypt.h" | sha256sum --check - \
 && echo "adb54857d4078c71578d765517efcd5adf9907f1c50e0e3197177c1605c955d3  /patches/ssr-auth-hmac-borrowed.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-auth-hmac-borrowed.patch \
 && git -C /src/ssr apply /patches/ssr-auth-hmac-borrowed.patch \
 && echo "0608d39cabd6ab437aac1fee4dc85857071367b9c5cda53dc7b566e0decc1f60  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "504ed4f7429efefc8f9a721426f4231310c8967c9535af332f21bee9fbe2950c  /src/ssr/src/encrypt.c" | sha256sum --check - \
 && echo "bb9eca415ed8078230771b3fe43b64f6f70a501a63a16a0c672a057b14a10ac2  /src/ssr/src/encrypt.h" | sha256sum --check - \
 && echo "f99fb734134f0177d4672e7df0cfff2e82f7eb2346ea6e6b6230539cd6a40580  /src/ssr/src/CMakeLists.txt" | sha256sum --check - \
 && echo "2e965cbb55352dec64bfd578fffa4afd3e7cb910f46077faaffb4b86d4df9fd1  /patches/ssr-openssl-stack-hmac.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-openssl-stack-hmac.patch \
 && git -C /src/ssr apply /patches/ssr-openssl-stack-hmac.patch \
 && echo "af9c97d5298f80b26f721a65080d303735ec6491e594ed64af4da3f65c63bb25  /src/ssr/src/CMakeLists.txt" | sha256sum --check - \
 && echo "9f038cb1c20246c7dfccdb22e1464455090888ef4d271949a8a3391e34b9b3d6  /src/ssr/src/encrypt.c" | sha256sum --check - \
 && echo "ca9c0f6ac310510268e441ece765f40761e95e3e31a6b1649513fda644541c26  /src/ssr/src/udp_ssr_server.c" | sha256sum --check - \
 && echo "40ad44fb1af23ee6fe60c7f04a9b622808ae9e36fb98354178424243aaf1d3c0  /src/ssr/src/udp_ssr_client.c" | sha256sum --check - \
 && echo "9f80faabfdc5dadbb7ebbbf1f78eec11b96817b816b0d17480290cc848acef64  /patches/ssr-udp-shutdown.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check /patches/ssr-udp-shutdown.patch \
 && git -C /src/ssr apply /patches/ssr-udp-shutdown.patch \
 && echo "bc766e6e7156944ccb81c1d9648fe178578b824b5f7be71b3a255fc1b69d3c80  /src/ssr/src/udp_ssr_server.c" | sha256sum --check - \
 && echo "46f5791f3d8ce87a21412043cd54de152b69301bf4f2583a6f2303c1207f135c  /src/ssr/src/udp_ssr_client.c" | sha256sum --check - \
 && echo "e0387013acd9580fbcabab41f203843aa9308ea16c37ffa0a861648eeae5e716  /patches/ssr-ordered-download.patch" | sha256sum --check - \
 && echo "de2008ae97291dbff9ec3f28c3ad4c0fc6309daee17ce6b29b680446f137db70  /src/ssr/src/obfs/auth.h" | sha256sum --check - \
 && echo "3899c7dd946405e0f792b6c624f4ab36d26f38547a1c9b518c804327e004596c  /src/ssr/src/server/server.c" | sha256sum --check - \
 && echo "516d9f7cbf01e216e8f79486844ce737aa31842c0e32ba236ddff1385f357827  /src/ssr/src/ssr_executive.c" | sha256sum --check - \
 && echo "909a298dbc56845861ce64de26d05e09cdb83e17113765b69ed5e0b46ae8d29c  /src/ssr/src/ssr_executive.h" | sha256sum --check - \
 && git -C /src/ssr apply --check --whitespace=error-all /patches/ssr-ordered-download.patch \
 && git -C /src/ssr apply --whitespace=error-all /patches/ssr-ordered-download.patch \
 && echo "2a139e7c8130dd9f0fe5fada64358bef6ac443b85ced7bb113bde91bfd38d58e  /src/ssr/src/encrypt.c" | sha256sum --check - \
 && echo "762a18f74b9230d568652a199bbf0e7b13782b9f4bc1a4b02f77f51b7f1f941a  /src/ssr/src/obfs/auth.c" | sha256sum --check - \
 && echo "d6aebd909c5fe5e7acbf4994296c238d814b9a03b5514cf0018d4dfb3eefd804  /src/ssr/src/obfs/auth.h" | sha256sum --check - \
 && echo "1a1149e0ad99dacd997964cc23688c5a88a9378cf51eedd4afd78565b4c7792f  /src/ssr/src/server/server.c" | sha256sum --check - \
 && echo "bdb7dd81ff77afacc9c534a9dadd75850797157592c9b3492aacc7bc25722d46  /src/ssr/src/ssr_executive.c" | sha256sum --check - \
 && echo "e0ee670c43ba5a63eb5aaaa4be8811d13b302ef1fd3925c8b1e52ba5ac011021  /src/ssr/src/ssr_executive.h" | sha256sum --check - \
 && echo "5e6c3fb190a77686594ed4af66a2e7444dc289c8a32f13a3aa25d31118133a7a  /patches/ssr-owned-ticket.patch" | sha256sum --check - \
 && echo "c93f91b1c47bbaf41516e14378935ff07bf5d29e94b5fa23ff4fa5e6ce8b24de  /src/ssr/src/obfs/tls1.2_ticket.c" | sha256sum --check - \
 && echo "9e897837937c1057a3c13666f0ab4b37ec047ce2123a3cb4c76fc89181012183  /src/ssr/src/obfs/tls1.2_ticket.h" | sha256sum --check - \
 && echo "36edfd320e2beaffab1c2a91f40bfa6a8464cfc85b398d684bc9587a65c7f7ce  /src/ssr/src/tunnel.c" | sha256sum --check - \
 && echo "f4bdaaf2280cd815f2296baa19564212f5fd2abb2e6ced16eff906d9fd2649b3  /src/ssr/src/tunnel.h" | sha256sum --check - \
 && git -C /src/ssr apply --check --whitespace=error-all /patches/ssr-owned-ticket.patch \
 && git -C /src/ssr apply --whitespace=error-all /patches/ssr-owned-ticket.patch \
 && echo "7b72d60c7e65607f3e4542fe2f0e85e5e93ceec5b3af5089ef8c49c05fba5c09  /src/ssr/src/obfs/tls1.2_ticket.c" | sha256sum --check - \
 && echo "0142194e8cc5d0f7ade799ff14c2cd7aa32d7bdcf54a1fe9d14949cc4873d4a3  /src/ssr/src/obfs/tls1.2_ticket.h" | sha256sum --check - \
 && echo "1b58b5c99956f25b70faadead274754f469a8ce05d6871549a5efb11e1229212  /src/ssr/src/server/server.c" | sha256sum --check - \
 && echo "5f68a1d4e0562ec9ff867e4923504c50f5fccea7a07035227e50f43704145e1c  /patches/ssr-board-cores.patch" | sha256sum --check - \
 && git -C /src/ssr apply --check --whitespace=error-all /patches/ssr-board-cores.patch \
 && git -C /src/ssr apply --whitespace=error-all /patches/ssr-board-cores.patch \
 && echo "8ac6a358518ead87f3f1fcab1ae7ab5ad8aef5c40c28976442982615a103acf8  /src/ssr/src/server/server.c" | sha256sum --check - \
 && echo "0f26a13e27b2214ac5e9d3a5cb757e4dae06f9e5a6dd7c26369e9d6c753e2528  /src/ssr/src/ssr_executive.c" | sha256sum --check - \
 && echo "e833e773f9247c5768699b4b255f3053647f9d0452e67ab759920f2aab093039  /src/ssr/src/ssr_executive.h" | sha256sum --check - \
 && echo "e9fe80868fb6f501cf3a165cd61ff5fe049338c69e5ae0fe329cb5b001f3bbae  /src/ssr/src/tunnel.c" | sha256sum --check - \
 && echo "5e673e049ca032e31ab99ffa299f14eb640153d9998dbcd8ca45a482a3f9cbae  /src/ssr/src/tunnel.h" | sha256sum --check - \
 && cmake -S /src/ssr -B /src/ssr/build -DCMAKE_BUILD_TYPE=Release -DROUTERVPN_OPENSSL_AES=ON -DOPENSSL_USE_STATIC_LIBS=TRUE \
 && sh /tests/test-ssr-obfs-abi.sh /src/ssr /src/ssr/build \
 && cmake --build /src/ssr/build --parallel 2 \
 && strip --strip-unneeded /src/ssr/build/src/ssr-server \
 && test -x /src/ssr/build/src/ssr-server \
 && /src/ssr/build/src/ssr-server -h >/dev/null 2>&1

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=start-layer-build /out/router-vpn-start-layer-relay /usr/local/bin/router-vpn-start-layer-relay
COPY --from=start-layer-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=overtls-build /out/bin/overtls-bin /usr/local/bin/overtls-bin
COPY --from=ssr-build /src/ssr/build/src/ssr-server /usr/local/bin/ssr-server
COPY --from=ssr-build /usr/share/doc/libssl-dev/copyright /usr/share/licenses/ssr-server/OpenSSL-COPYRIGHT
COPY --from=ssr-build /usr/share/common-licenses/Apache-2.0 /usr/share/licenses/ssr-server/Apache-2.0
COPY --chmod=0755 server/aux-proxies/entrypoint.sh /usr/local/bin/router-vpn-aux-proxies
RUN /usr/local/bin/router-vpn-start-layer-relay -h >/dev/null \
 && /usr/local/bin/overtls-bin --version >/dev/null \
 && /usr/local/bin/ssr-server -h >/dev/null 2>&1
ENTRYPOINT ["/usr/local/bin/router-vpn-aux-proxies"]
