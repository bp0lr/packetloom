package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// TLSConfigured reports whether API/proxy listener TLS is enabled.
func (c *Config) TLSConfigured() bool {
	return c != nil && c.TLSCertFile != "" && c.TLSKeyFile != ""
}

// ServerTLSConfig loads the configured certificate for listener TLS.
// nextProtos restricts ALPN (the proxy uses HTTP/1.1 only).
func (c *Config) ServerTLSConfig(nextProtos []string) (*tls.Config, error) {
	if !c.TLSConfigured() {
		return nil, nil
	}
	certPEM, err := readRegularFile(c.TLSCertFile, 16<<20, false)
	if err != nil {
		return nil, fmt.Errorf("config: read TLS certificate: %w", err)
	}
	keyPEM, err := readRegularFile(c.TLSKeyFile, 4<<20, true)
	if err != nil {
		return nil, fmt.Errorf("config: read TLS key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("config: load TLS certificate: %w", err)
	}
	var leaf *x509.Certificate
	if len(cert.Certificate) > 0 {
		leaf, _ = x509.ParseCertificate(cert.Certificate[0])
		cert.Leaf = leaf
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   nextProtos,
	}, nil
}

// InternalProxyTLS returns the configured certificate PEM and a matching SAN
// hostname (if any) for internal replay connections to an HTTPS proxy
// listener. The caller adds the PEM to its trust roots and maps the SAN host to
// the local proxy listener so certificate verification succeeds without
// disabling verification.
func (c *Config) InternalProxyTLS() ([]byte, string, error) {
	if !c.TLSConfigured() {
		return nil, "", nil
	}
	raw, err := readRegularFile(c.TLSCertFile, 16<<20, false)
	if err != nil {
		return nil, "", fmt.Errorf("config: read TLS certificate: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, "", errors.New("config: TLS certificate file has no PEM CERTIFICATE")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("config: parse TLS certificate: %w", err)
	}
	host := ""
	if len(leaf.DNSNames) > 0 {
		host = leaf.DNSNames[0]
	} else if len(leaf.IPAddresses) > 0 {
		host = leaf.IPAddresses[0].String()
	}
	return raw, host, nil
}
