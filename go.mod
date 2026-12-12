module router-vpn

go 1.25.0

toolchain go1.26.3

godebug default=go1.24

require github.com/pion/dtls/v4 v4.0.3

require (
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/randutil v0.1.0 // indirect
	github.com/pion/rtcp v1.2.17 // indirect
	github.com/pion/transport/v4 v4.1.0 // indirect
	golang.org/x/crypto v0.48.0 // indirect
)

require (
	github.com/pion/rtp v1.10.5
	github.com/pion/srtp/v3 v3.0.13
	github.com/pion/transport/v5 v5.1.6
)

require (
	golang.org/x/net v0.49.0
	golang.org/x/sys v0.41.0 // indirect
)
