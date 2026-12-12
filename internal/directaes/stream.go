package directaes

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"
)

// Both endpoints independently reproduce the same two exact non-CA leaves.
// Their identity lifetime follows the device seed, so no certificate file,
// public roots, or platform-dependent trust settings are required.
func certificate(key [32]byte, role string, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	seed, err := derive(key, "tls12/ed25519/"+role, ed25519.SeedSize)
	if err != nil {
		return tls.Certificate{}, err
	}
	private := ed25519.NewKeyFromSeed(seed)
	clear(seed)
	name := role + ".invalid"
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Unix(0, 0).UTC(),
		NotAfter:              time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}, nil
}

func newStream(raw net.Conn, key [32]byte, client bool) (*tls.Conn, error) {
	local, err := certificate(key, "client", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	peer, err := certificate(key, "server", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	if !client {
		local, peer = peer, local
	}
	clear(peer.PrivateKey.(ed25519.PrivateKey))
	roots := x509.NewCertPool()
	roots.AddCert(peer.Leaf)
	// Go does not allow TLS 1.3 cipher-suite selection. TLS 1.2 with this
	// single ECDHE suite enforces AES-256-GCM even without AES hardware.
	config := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS12,
		CipherSuites:           []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
		Certificates:           []tls.Certificate{local},
		SessionTicketsDisabled: true,
	}
	if client {
		config.RootCAs = roots
		config.ServerName = peer.Leaf.DNSNames[0]
		return tls.Client(raw, config), nil
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = roots
	return tls.Server(raw, config), nil
}
