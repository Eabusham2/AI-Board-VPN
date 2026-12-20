FROM golang:1.26.3-alpine AS enrollment-build
WORKDIR /src
COPY go.mod ./
COPY cmd/enrollment-supervisor ./cmd/enrollment-supervisor
COPY internal/enrollment ./internal/enrollment
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/router-vpn-enrollment-supervisor ./cmd/enrollment-supervisor

FROM golang:1.26.3-alpine AS plugin
ARG V2RAY_PLUGIN_COMMIT=7466d1f3a124a0e9f98184a5e0b2d766371c2d84
RUN apk add --no-cache ca-certificates curl tar git
COPY server/ss-v2ray/frames-plugin.patch /patches/frames-plugin.patch
COPY server/ss-v2ray/frames-v2ray.patch /patches/frames-v2ray.patch
COPY server/ss-v2ray/frames-hub.patch /patches/frames-hub.patch
COPY server/ss-v2ray/frames-reader.patch /patches/frames-reader.patch
RUN mkdir -p /src/v2ray-plugin /out \
 && curl -fL --retry 5 --retry-delay 2 \
      "https://github.com/shadowsocks/v2ray-plugin/archive/${V2RAY_PLUGIN_COMMIT}.tar.gz" \
      -o /tmp/v2ray-plugin.tar.gz \
 && tar -xzf /tmp/v2ray-plugin.tar.gz -C /src/v2ray-plugin --strip-components=1 \
 && rm -f /tmp/v2ray-plugin.tar.gz \
 && cd /src/v2ray-plugin \
 && test "$(go list -mod=readonly -m -f '{{.Version}}' github.com/v2fly/v2ray-core/v5)" = v5.54.2 \
 && go mod download github.com/v2fly/v2ray-core/v5 \
 && go mod verify \
 && cp -R "$(go env GOMODCACHE)/github.com/v2fly/v2ray-core/v5@v5.54.2" /src/v2ray-core \
 && chmod -R u+w /src/v2ray-core \
 && echo "24ca03abab72324ec27ff1c5cfb4942dd0f66c1ffbec9cdc3a6da668127496ed  /src/v2ray-plugin/main.go" | sha256sum -c - \
 && echo "c5ba44c544a1235a449f5d408b25fa4e8b15b69ec69477620051a0358e2cbfd1  /patches/frames-plugin.patch" | sha256sum -c - \
 && git -C /src/v2ray-plugin apply --check --unidiff-zero --whitespace=error-all /patches/frames-plugin.patch \
 && git -C /src/v2ray-plugin apply --unidiff-zero --whitespace=error-all /patches/frames-plugin.patch \
 && echo "e2ec37f35bdcdb41fbda5cb6bc8ddeb7f585226638c2acb4fa01c7549112da74  /src/v2ray-plugin/main.go" | sha256sum -c - \
 && echo "9cc38c19d7cfa0ffac89db51db3c1c9372846dfa8f291f352b8968a88258dccb  /src/v2ray-core/transport/internet/websocket/connection.go" | sha256sum -c - \
 && echo "fecf75f7d626fe25373d65beb07b62f9e5b45715b06a1a78b96e1f2724b31d58  /patches/frames-v2ray.patch" | sha256sum -c - \
 && git -C /src/v2ray-core apply --check --unidiff-zero --whitespace=error-all /patches/frames-v2ray.patch \
 && git -C /src/v2ray-core apply --unidiff-zero --whitespace=error-all /patches/frames-v2ray.patch \
 && echo "5d3551a9f48a44c440aa0aac9fad14506feb964a6f39ad522e78f6aab872c956  /src/v2ray-core/transport/internet/websocket/connection.go" | sha256sum -c - \
 && echo "5ffea2952717d3cb92500abd0c0fbe1d779fcacf5189c84bd241b28ab3c0995a  /src/v2ray-core/transport/internet/websocket/hub.go" | sha256sum -c - \
 && echo "8e61cb8b7e2bb9b3e007b47b2c48c6497af4fddc41ffcb370534eafa39f7fe46  /patches/frames-hub.patch" | sha256sum -c - \
 && git -C /src/v2ray-core apply --check --unidiff-zero --whitespace=error-all /patches/frames-hub.patch \
 && git -C /src/v2ray-core apply --unidiff-zero --whitespace=error-all /patches/frames-hub.patch \
 && echo "02eb0f21cfed4abab8d05acacb6245937e6fc9d8b5b6a8b52e631f8ede284e3c  /src/v2ray-core/transport/internet/websocket/hub.go" | sha256sum -c - \
 && echo "a99862ff7c5859f33a220f5590247346012f39a5d2a277a74e4fa639d17e6ec9  /src/v2ray-core/proxy/freedom/freedom.go" | sha256sum -c - \
 && echo "a82185c422b68fa73f4fd1fb6158bda684d30a1fc03084e34ea460c77cf538fb  /patches/frames-reader.patch" | sha256sum -c - \
 && git -C /src/v2ray-core apply --check --unidiff-zero --whitespace=error-all /patches/frames-reader.patch \
 && git -C /src/v2ray-core apply --unidiff-zero --whitespace=error-all /patches/frames-reader.patch \
 && echo "469f1a3ce35c0f3694aaae6b70701c3f191d2b154433df6785e5d68d70038221  /src/v2ray-core/proxy/freedom/freedom.go" | sha256sum -c - \
 && go mod edit -replace github.com/v2fly/v2ray-core/v5=/src/v2ray-core \
 && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/v2ray-plugin .

FROM ghcr.io/shadowsocks/ssserver-rust:v1.25.0
COPY --from=enrollment-build /out/router-vpn-enrollment-supervisor /usr/local/bin/router-vpn-enrollment-supervisor
COPY --from=plugin /out/v2ray-plugin /usr/bin/v2ray-plugin
COPY server/ss-v2ray/entrypoint.sh /usr/bin/router-vpn-ss-v2ray
RUN chmod +x /usr/bin/router-vpn-ss-v2ray /usr/bin/v2ray-plugin
ENTRYPOINT ["/usr/bin/router-vpn-ss-v2ray"]
