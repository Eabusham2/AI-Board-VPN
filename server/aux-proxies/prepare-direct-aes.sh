#!/bin/sh
# Isolate the Linux relay from the app and supervisor module graphs.
# The DTLS state machine still seals each datagram and allocates its sequence.
set -eu
test "$(go list -m -mod=readonly -f '{{.Version}}' github.com/pion/dtls/v4)" = v4.0.3
echo '2f9b58bce44acd5f0ca1b81afedb1df0c060cc122bfd583d7f3345dd97ff9473  patches/direct-aes-server-batch.patch' | sha256sum -c -
echo '4d0f74e0d2399200a08098a9f44c29f69546363883d3e037b19a5005a2edce90  patches/pion-dtls-server-batch.patch' | sha256sum -c -
echo '8c35777dcea8b26cd67824cfc3356df4314c90567dedd01309ee5078c662aec8  internal/directaes/datagram.go' | sha256sum -c -
echo 'cd472aff95dbf28e3704fae2f06bf18e98e217c6992fb33008bf687b7034b2f6  cmd/start-layer-relay/direct.go' | sha256sum -c -
git apply --check patches/direct-aes-server-batch.patch
git apply patches/direct-aes-server-batch.patch
go mod edit -require=golang.org/x/net@v0.49.0
go list -mod=readonly -deps ./cmd/start-layer-relay >/dev/null
go mod verify
go mod vendor
echo '3f62e3b17b4d82f2998bbc2a5203298f82b641d0fa1175e4c772436b395c95af  internal/directaes/datagram.go' | sha256sum -c -
echo '227f3d535ed4fd9516e167fa19fde3123d8dcedc286e1ec14de9cad4b725b176  cmd/start-layer-relay/direct.go' | sha256sum -c -
echo 'bf89087fe37460a3964c9590c1073b06d0e7a0e3ff3ae0f482c40618df96b618  cmd/start-layer-relay/direct_batch_linux.go' | sha256sum -c -
cd vendor/github.com/pion/dtls/v4
echo 'b60e966d2e73cbd716e4ae14556fa9dc473e86821c805eface9489867731e9a4  conn.go' | sha256sum -c -
echo '31d9441f44a9562e9e2535e876738ff0f6437360deb00c09adee4c2dd4a991e5  internal/ciphersuite/tls_13_record_protection.go' | sha256sum -c -
echo 'afb8ca82c56617c3120efaf3e7609f1f7f65fc585b187aeaa4eddd95a8242cdd  internal/net/udp/packet_conn.go' | sha256sum -c -
git apply --check ../../../../../patches/pion-dtls-server-batch.patch
git apply ../../../../../patches/pion-dtls-server-batch.patch
echo 'b4a97c61d7ef57778aa26549c7cf4872cb61e41cf75309411735e8d9f865293c  conn.go' | sha256sum -c -
echo '8c2f4dc110fb3bbd3de41ce653470241be5a270f6c52f2f99a34e01f175b302d  internal/ciphersuite/tls_13_record_protection.go' | sha256sum -c -
echo '450f4fb2c9a78ecea8e7b6b715dae224024228d7c8480908336554fa6501b2a6  internal/net/udp/packet_conn.go' | sha256sum -c -
