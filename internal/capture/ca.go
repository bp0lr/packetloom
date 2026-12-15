package capture

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	mitmcert "github.com/lqqyt2423/go-mitmproxy/cert"
)

// File names used by cert.NewSelfSignCA inside the CA directory.
// They are referenced to validate consistency before opening the CA: if partial
// material exists, identity is not regenerated silently.
const (
	caBundleFile = "mitmproxy-ca.pem"      // private key + root certificate
	caCertFile   = "mitmproxy-ca-cert.pem" // public certificate
	caCertCER    = "mitmproxy-ca-cert.cer" // public certificate (DER-like PEM)

	caDirMode  os.FileMode = 0o700
	caKeyMode  os.FileMode = 0o600
	caCertMode os.FileMode = 0o644
)

// CAStore owns the persistent CA material used for MITM.
//
// Contract:
//   - The private key is never exported: RootCertPEM returns only the public
//     certificate.
//   - A directory with partial or corrupt material stops startup with
//     ErrCAInconsistent; a new CA is never generated on existing remnants.
//   - Permissions are tightened on open (dir 0700, key 0600, cert 0644).
type CAStore struct {
	dir string
	ca  mitmcert.CA
}

// OpenCA opens (or creates once) the persistent CA in dir.
//
// Creation: only happens when the directory contains none of the CA files. If
// any partial subset exists, ErrCAInconsistent is returned so the trusted
// identity is not replaced.
func OpenCA(dir string) (*CAStore, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: empty CA directory", ErrCAInconsistent)
	}
	if err := os.MkdirAll(dir, caDirMode); err != nil {
		return nil, fmt.Errorf("packetloom/capture: create CA dir: %w", err)
	}
	if err := os.Chmod(dir, caDirMode); err != nil { // #nosec G302 -- directory permissions are 0700
		return nil, fmt.Errorf("packetloom/capture: chmod CA dir: %w", err)
	}

	exists := map[string]bool{}
	for _, name := range []string{caBundleFile, caCertFile, caCertCER} {
		_, statErr := os.Stat(filepath.Join(dir, name))
		switch {
		case statErr == nil:
			exists[name] = true
		case errors.Is(statErr, os.ErrNotExist):
		default:
			return nil, fmt.Errorf("packetloom/capture: stat CA file %s: %w", name, statErr)
		}
	}

	if !exists[caBundleFile] {
		if exists[caCertFile] || exists[caCertCER] {
			// There is a public certificate but no private key/cert: regenerating
			// would change the identity perceived by clients.
			return nil, fmt.Errorf("%w: public cert present without private bundle in %s", ErrCAInconsistent, dir)
		}
		// No prior material: create once.
		if _, err := mitmcert.NewSelfSignCA(dir); err != nil {
			return nil, fmt.Errorf("packetloom/capture: create CA: %w", err)
		}
	}

	// The existing bundle must contain a healthy, matching key and
	// certificate pair; otherwise nothing is touched and it fails closed.
	bundlePath := filepath.Join(dir, caBundleFile)
	raw, err := os.ReadFile(bundlePath) // #nosec G304 -- CA bundle under configured data directory
	if err != nil {
		return nil, fmt.Errorf("packetloom/capture: read CA bundle: %w", err)
	}
	if _, err := tls.X509KeyPair(raw, raw); err != nil {
		return nil, fmt.Errorf("%w: bundle %s is not a matching key/cert pair: %v", ErrCAInconsistent, bundlePath, err)
	}

	ca, err := mitmcert.NewSelfSignCA(dir)
	if err != nil {
		return nil, fmt.Errorf("packetloom/capture: load CA: %w", err)
	}

	store := &CAStore{dir: dir, ca: ca}
	if err := store.hardenPermissions(); err != nil {
		return nil, err
	}
	if err := store.validateRoot(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *CAStore) hardenPermissions() error {
	modes := map[string]os.FileMode{
		caBundleFile: caKeyMode,
		caCertFile:   caCertMode,
		caCertCER:    caCertMode,
	}
	for name, mode := range modes {
		path := filepath.Join(s.dir, name)
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			// cert.cer is optional; the bundle and public .pem are not.
			if name == caCertCER {
				continue
			}
			return fmt.Errorf("%w: missing %s", ErrCAInconsistent, path)
		}
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("packetloom/capture: chmod %s: %w", path, err)
		}
	}
	return nil
}

func (s *CAStore) validateRoot() error {
	root := s.ca.GetRootCA()
	if root == nil {
		return fmt.Errorf("%w: nil root certificate", ErrCAInconsistent)
	}
	if !root.IsCA {
		return fmt.Errorf("%w: root certificate is not a CA", ErrCAInconsistent)
	}
	if root.NotAfter.IsZero() {
		return fmt.Errorf("%w: root certificate without expiry", ErrCAInconsistent)
	}
	now := time.Now()
	if now.After(root.NotAfter) {
		return fmt.Errorf("%w: root certificate expired at %s", ErrCAInconsistent, root.NotAfter.Format(time.RFC3339))
	}
	if now.Before(root.NotBefore) {
		return fmt.Errorf("%w: root certificate not valid before %s", ErrCAInconsistent, root.NotBefore.Format(time.RFC3339))
	}
	return nil
}

// Dir returns the CA's private directory.
func (s *CAStore) Dir() string { return s.dir }

// RootCertPEM returns the public certificate in PEM without the private key.
func (s *CAStore) RootCertPEM() ([]byte, error) {
	path := filepath.Join(s.dir, caCertFile)
	raw, err := os.ReadFile(path) // #nosec G304 -- CA certificate under configured data directory
	if err != nil {
		return nil, fmt.Errorf("packetloom/capture: read CA certificate: %w", err)
	}
	// The parsed certificate is re-encoded to avoid copying blocks other than
	// the certificate (for example, keys if the file was tampered with).
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%w: %s has no CERTIFICATE block", ErrCAInconsistent, path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse CA certificate: %v", ErrCAInconsistent, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil
}

// RootCert returns a copy of the root certificate for inspection.
func (s *CAStore) RootCert() *x509.Certificate {
	root := s.ca.GetRootCA()
	if root == nil {
		return nil
	}
	clone := *root
	return &clone
}

// GetCert delegates leaf certificate issuance to the persistent CA.
func (s *CAStore) GetCert(commonName string) (*tls.Certificate, error) {
	return s.ca.GetCert(commonName)
}

// LoadUpstreamPool builds the trust pool for upstream verification.
//
// An empty path returns nil: verification uses system roots (normal crypto/tls
// behavior). A non-empty path starts from x509.SystemCertPool and adds every
// valid CERTIFICATE PEM in the file: custom trust is additive, never exclusive.
// If system roots cannot be loaded an explicit error is returned; they are not
// replaced silently. Verification is never disabled.
func LoadUpstreamPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured upstream CA bundle
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrUpstreamCAInvalid, path, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("%w: load system roots: %v", ErrUpstreamCAInvalid, err)
	}
	if pool == nil {
		pool = x509.NewCertPool()
	}
	added := 0
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse %s: %v", ErrUpstreamCAInvalid, path, err)
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 {
		return nil, fmt.Errorf("%w: %s contains no CERTIFICATE blocks", ErrUpstreamCAInvalid, path)
	}
	return pool, nil
}
