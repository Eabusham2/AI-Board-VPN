module router-vpn

go 1.25.0

toolchain go1.26.3

// Retain existing runtime defaults while declaring the APIs already in use.
godebug default=go1.24

require github.com/pion/dtls/v4 v4.0.3

require (
	github.com/pion/logging v0.2.4 // indirect
	github.com/pion/transport/v5 v5.1.6 // indirect
	golang.org/x/crypto v0.48.0 // indirect
	golang.org/x/sys v0.41.0 // indirect
)
