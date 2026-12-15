package capture

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const (
	tlsHelperEnv      = "PACKETLOOM_UPSTREAM_TLS_HELPER"
	tlsHelperDirEnv   = "PACKETLOOM_UPSTREAM_TLS_DIR"
	tlsSystemCertEnv  = "PACKETLOOM_UPSTREAM_TLS_SYSTEM_CERT"
	tlsSystemKeyEnv   = "PACKETLOOM_UPSTREAM_TLS_SYSTEM_KEY"
	tlsCustomFileName = "custom-ca.pem"
)

func TestLoadUpstreamPoolRejectsUnusableFiles(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.pem")
	if _, err := LoadUpstreamPool(missing); !errors.Is(err, ErrUpstreamCAInvalid) {
		t.Fatalf("missing file error = %v, want ErrUpstreamCAInvalid", err)
	}

	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUpstreamPool(empty); !errors.Is(err, ErrUpstreamCAInvalid) {
		t.Fatalf("empty file error = %v, want ErrUpstreamCAInvalid", err)
	}

	noCert := filepath.Join(dir, "key-only.pem")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not a certificate")})
	if err := os.WriteFile(noCert, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUpstreamPool(noCert); !errors.Is(err, ErrUpstreamCAInvalid) {
		t.Fatalf("file without CERTIFICATE blocks error = %v, want ErrUpstreamCAInvalid", err)
	}

	corrupt := filepath.Join(dir, "corrupt.pem")
	corruptPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("garbage")})
	if err := os.WriteFile(corrupt, corruptPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadUpstreamPool(corrupt); !errors.Is(err, ErrUpstreamCAInvalid) {
		t.Fatalf("corrupt certificate error = %v, want ErrUpstreamCAInvalid", err)
	}
}

// TestLoadUpstreamPoolAddsCustomCA checks in-process that the custom file is
// added to the system pool (without replacing it) and that verification stays
// strict: unknown CA and wrong hostname are rejected.
func TestLoadUpstreamPoolAddsCustomCA(t *testing.T) {
	dir := t.TempDir()
	customCA := newTestCertAuthority(t, "packetloom-test-custom-root")
	customFile := filepath.Join(dir, "custom-ca.pem")
	if err := os.WriteFile(customFile, customCA.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	pool, err := LoadUpstreamPool(customFile)
	if err != nil {
		t.Fatalf("LoadUpstreamPool: %v", err)
	}
	if pool == nil {
		t.Fatal("LoadUpstreamPool returned a nil pool for a valid custom file")
	}
	customLeaf := customCA.issue(t, "custom.test")
	if err := handshakeWithPool(pool, customLeaf, "custom.test"); err != nil {
		t.Fatalf("custom CA must be trusted additively: %v", err)
	}
	unknownCA := newTestCertAuthority(t, "packetloom-test-unknown-root")
	if err := handshakeWithPool(pool, unknownCA.issue(t, "unknown.test"), "unknown.test"); err == nil {
		t.Fatal("an unrelated CA must be rejected")
	}
	if err := handshakeWithPool(pool, customLeaf, "wrong.test"); err == nil {
		t.Fatal("a certificate for the wrong hostname must be rejected")
	}
}

// TestUpstreamPoolKeepsSystemRootsAndAddsCustomCA verifies, in a clean subprocess
// without Internet or machine roots, that the upstream pool trusts both system
// roots (synthesized via SSL_CERT_FILE/SSL_CERT_DIR) and the file's custom CA,
// and that it rejects another CA and a non-matching hostname.
func TestUpstreamPoolKeepsSystemRootsAndAddsCustomCA(t *testing.T) {
	if os.Getenv(tlsHelperEnv) == "1" {
		runUpstreamTLSHelper(t)
		return
	}
	if runtime.GOOS != "linux" {
		// The helper synthesizes "system" roots with SSL_CERT_FILE/SSL_CERT_DIR
		// in a fresh subprocess. That applies to Linux (builder and product
		// versions); on systems with a platform verifier those env vars are not
		// consulted. Cross-platform coverage of additive custom CA and
		// rejections remains in TestLoadUpstreamPoolAddsCustomCA.
		t.Skip("the system roots helper is exercised on Linux")
	}

	dir := t.TempDir()
	systemCA := newTestCertAuthority(t, "packetloom-test-system-root")
	systemRoots := filepath.Join(dir, "system-roots.pem")
	if err := os.WriteFile(systemRoots, systemCA.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	systemLeafCert, systemLeafKey := writeTestTLSPair(t, dir, "system-leaf", systemCA.issue(t, "system.test"))

	emptyCertDir := filepath.Join(dir, "empty-cert-dir")
	if err := os.Mkdir(emptyCertDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestUpstreamPoolKeepsSystemRootsAndAddsCustomCA$", "-test.count=1")
	cmd.Env = append(os.Environ(),
		tlsHelperEnv+"=1",
		tlsHelperDirEnv+"="+dir,
		tlsSystemCertEnv+"="+systemLeafCert,
		tlsSystemKeyEnv+"="+systemLeafKey,
		"SSL_CERT_FILE="+systemRoots,
		// An empty directory replaces machine bundles: the subprocess's only
		// "system" root is the synthetic one.
		"SSL_CERT_DIR="+emptyCertDir,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("TLS helper failed: %v\n%s", err, out)
	}
}

func runUpstreamTLSHelper(t *testing.T) {
	dir := os.Getenv(tlsHelperDirEnv)
	if dir == "" {
		t.Fatal("helper dir is empty")
	}
	systemLeaf, err := tls.LoadX509KeyPair(os.Getenv(tlsSystemCertEnv), os.Getenv(tlsSystemKeyEnv))
	if err != nil {
		t.Fatalf("load system leaf: %v", err)
	}

	customCA := newTestCertAuthority(t, "packetloom-test-custom-root")
	unknownCA := newTestCertAuthority(t, "packetloom-test-unknown-root")
	customFile := filepath.Join(dir, tlsCustomFileName)
	if err := os.WriteFile(customFile, customCA.pem, 0o600); err != nil {
		t.Fatalf("write custom CA: %v", err)
	}

	pool, err := LoadUpstreamPool(customFile)
	if err != nil {
		t.Fatalf("LoadUpstreamPool: %v", err)
	}
	if pool == nil {
		t.Fatal("LoadUpstreamPool returned a nil pool for a valid custom file")
	}

	if err := handshakeWithPool(pool, systemLeaf, "system.test"); err != nil {
		t.Fatalf("system root must stay trusted alongside the custom CA: %v", err)
	}
	customLeaf := customCA.issue(t, "custom.test")
	if err := handshakeWithPool(pool, customLeaf, "custom.test"); err != nil {
		t.Fatalf("custom CA must be trusted additively: %v", err)
	}
	unknownLeaf := unknownCA.issue(t, "unknown.test")
	if err := handshakeWithPool(pool, unknownLeaf, "unknown.test"); err == nil {
		t.Fatal("an unrelated CA must be rejected")
	}
	if err := handshakeWithPool(pool, customLeaf, "wrong.test"); err == nil {
		t.Fatal("a certificate for the wrong hostname must be rejected")
	}
}

// handshakeWithPool runs an in-memory TLS handshake using the upstream pool as
// the client's only trust source.
func handshakeWithPool(pool *x509.CertPool, leaf tls.Certificate, serverName string) error {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientConn.SetDeadline(deadline)
	_ = serverConn.SetDeadline(deadline)

	server := tls.Server(serverConn, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS12,
	})
	client := tls.Client(clientConn, &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- server.Handshake() }()
	clientErr := client.Handshake()
	_ = client.Close()
	<-errCh
	return clientErr
}

type testCertAuthority struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func newTestCertAuthority(t *testing.T, commonName string) *testCertAuthority {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	return &testCertAuthority{
		cert: cert,
		key:  priv,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (ca *testCertAuthority) issue(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: dnsName},
		DNSNames:              []string{dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

func writeTestTLSPair(t *testing.T, dir, name string, cert tls.Certificate) (certPath, keyPath string) {
	t.Helper()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("marshal %s key: %v", name, err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certPath = filepath.Join(dir, name+".crt")
	keyPath = filepath.Join(dir, name+".key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write %s cert: %v", name, err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write %s key: %v", name, err)
	}
	return certPath, keyPath
}
