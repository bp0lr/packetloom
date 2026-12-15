package config

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// EnvLookup abstracts os.LookupEnv for tests.
type EnvLookup func(string) (string, bool)

// maxOwnerKeyFileBytes bounds secret key files (hex/base64 or raw encoded).
const maxOwnerKeyFileBytes = 4096

// LoadServe loads the service configuration from an optional JSON file plus
// environment variables. Precedence:
//
//	explicit --config flag > PACKETLOOM_CONFIG > env-only configuration.
//
// Environment variables override JSON fields. If no JSON file is used, the
// service uses defaults plus environment variables and creates the owner
// project (PACKETLOOM_PROJECT_ID or "default").
func LoadServe(configPath string) (*Config, *Authenticator, error) {
	return LoadServeWithEnv(configPath, os.LookupEnv)
}

// LoadServeWithEnv is LoadServe with an injectable environment lookup.
func LoadServeWithEnv(configPath string, lookup EnvLookup) (*Config, *Authenticator, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if strings.TrimSpace(configPath) == "" {
		if v, ok := lookupTrim(lookup, "PACKETLOOM_CONFIG"); ok {
			configPath = v
		}
	}
	var cfg Config
	envOnly := strings.TrimSpace(configPath) == ""
	if envOnly {
		cfg = Default()
		cfg.EnvOnly = true
	} else {
		loaded, err := readConfigFile(configPath)
		if err != nil {
			return nil, nil, err
		}
		cfg = *loaded
	}
	ownerKey, err := applyEnv(&cfg, lookup, envOnly, false)
	if err != nil {
		return nil, nil, err
	}
	defer zeroBytes(ownerKey)
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	auth, err := buildAuthenticatorWithKey(&cfg, ownerKey)
	if err != nil {
		return nil, nil, err
	}
	return &cfg, auth, nil
}

func readConfigFile(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config: empty config path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("config: resolve %q: %w", path, err)
	}
	raw, err := os.ReadFile(abs) // #nosec G304 -- resolved config path supplied by operator
	if err != nil {
		return nil, fmt.Errorf("config: read %q: %w", abs, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	cfg := Default()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: decode %q: %w", abs, err)
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("config: decode %q: %w", abs, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("config: decode %q: %w", abs, err)
	}
	if _, ok := top["redaction"]; ok {
		cfg.redactionDeclared = true
	}
	if projectsRaw, ok := top["projects"]; ok {
		var rawProjects []map[string]json.RawMessage
		if err := json.Unmarshal(projectsRaw, &rawProjects); err == nil {
			for _, project := range rawProjects {
				if _, ok := project["allow_private"]; ok {
					cfg.scopeDeclared = true
				}
			}
		}
	}
	if limitsRaw, ok := top["limits"]; ok {
		var rawLimits map[string]json.RawMessage
		if err := json.Unmarshal(limitsRaw, &rawLimits); err != nil {
			return nil, fmt.Errorf("config: decode limits in %q: %w", abs, err)
		}
		cfg.limitsDeclaredKeys = make(map[string]bool, len(rawLimits))
		for key := range rawLimits {
			cfg.limitsDeclaredKeys[key] = true
		}
	}
	cfg.resolvePaths(filepath.Dir(abs))
	return &cfg, nil
}

func lookupTrim(lookup EnvLookup, name string) (string, bool) {
	value, ok := lookup(name)
	if !ok {
		return "", false
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	return value, true
}

func splitList(value string) ([]string, error) {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty element in comma-separated list")
		}
		out = append(out, part)
	}
	return out, nil
}

func applyEnv(c *Config, lookup EnvLookup, envOnly, offline bool) ([]byte, error) {
	if raw, ok := lookup("PACKETLOOM_FEATURES"); ok {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			c.Features = []string{}
		} else {
			parts, err := splitList(trimmed)
			if err != nil {
				return nil, fmt.Errorf("config: PACKETLOOM_FEATURES: %w", err)
			}
			c.Features = parts
		}
		c.featuresResolved = false
	}
	if err := c.resolveFeatures(); err != nil {
		return nil, err
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_PROXY_ADDR"); ok {
		c.ProxyAddr = v
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_API_ADDR"); ok {
		c.APIAddr = v
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_DATA_DIR"); ok {
		abs, err := filepath.Abs(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_DATA_DIR %q: %w", v, err)
		}
		c.DataDir = filepath.Clean(abs)
	}
	if envOnly {
		if strings.TrimSpace(c.DataDir) == "" {
			abs, err := filepath.Abs("packetloom-data")
			if err != nil {
				return nil, fmt.Errorf("config: default data_dir: %w", err)
			}
			c.DataDir = filepath.Clean(abs)
		}
		if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
			return nil, fmt.Errorf("config: create data_dir %q: %w", c.DataDir, err)
		}
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_ALLOWED_CLIENTS"); ok {
		if !c.HasFeature(FeatureNetworkGuard) {
			return nil, errors.New("config: PACKETLOOM_ALLOWED_CLIENTS requires feature \"network_guard\"")
		}
		parts, err := splitList(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_ALLOWED_CLIENTS: %w", err)
		}
		c.AllowedClients = parts
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_API_ALLOWED_HOSTS"); ok {
		if !c.HasFeature(FeatureNetworkGuard) {
			return nil, errors.New("config: PACKETLOOM_API_ALLOWED_HOSTS requires feature \"network_guard\"")
		}
		parts, err := splitList(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_API_ALLOWED_HOSTS: %w", err)
		}
		c.APIAllowedHosts = parts
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_TLS_CERT"); ok {
		if !c.HasFeature(FeatureTLS) {
			return nil, errors.New("config: PACKETLOOM_TLS_CERT requires feature \"tls\"")
		}
		abs, err := filepath.Abs(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_TLS_CERT %q: %w", v, err)
		}
		c.TLSCertFile = filepath.Clean(abs)
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_TLS_KEY"); ok {
		if !c.HasFeature(FeatureTLS) {
			return nil, errors.New("config: PACKETLOOM_TLS_KEY requires feature \"tls\"")
		}
		abs, err := filepath.Abs(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_TLS_KEY %q: %w", v, err)
		}
		c.TLSKeyFile = filepath.Clean(abs)
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_UPSTREAM_INSECURE"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_UPSTREAM_INSECURE %q must be boolean", v)
		}
		c.UpstreamInsecure = &b
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_UPSTREAM_INSECURE_PRIVATE"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_UPSTREAM_INSECURE_PRIVATE %q must be boolean", v)
		}
		c.UpstreamInsecurePrivate = &b
	}
	if v, ok := lookupTrim(lookup, "PACKETLOOM_PANEL_AUTOLOGIN"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_PANEL_AUTOLOGIN %q must be boolean", v)
		}
		c.PanelAutoLogin = b
	}
	projectID := ""
	if v, ok := lookupTrim(lookup, "PACKETLOOM_PROJECT_ID"); ok {
		projectID = v
	}

	rawKey, rawKeySet := lookup("PACKETLOOM_KEY")
	rawKeyFile, rawKeyFileSet := lookup("PACKETLOOM_KEY_FILE")
	rawKeySet = rawKeySet && strings.TrimSpace(rawKey) != ""
	rawKeyFileSet = rawKeyFileSet && strings.TrimSpace(rawKeyFile) != ""
	if offline {
		// Offline maintenance commands must not require runtime secrets or TLS
		// material to be mounted.
		rawKey, rawKeySet = "", false
		rawKeyFile, rawKeyFileSet = "", false
	}
	if rawKeySet && rawKeyFileSet {
		return nil, errors.New("config: PACKETLOOM_KEY and PACKETLOOM_KEY_FILE are mutually exclusive")
	}
	if (rawKeySet || rawKeyFileSet) && !c.HasFeature(FeatureAuth) {
		return nil, errors.New("config: PACKETLOOM_KEY/PACKETLOOM_KEY_FILE require feature \"auth\"")
	}
	var ownerKey []byte
	var err error
	if rawKeySet {
		ownerKey, err = parseOwnerKey([]byte(rawKey))
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_KEY: %w", err)
		}
	} else if rawKeyFileSet {
		path, absErr := filepath.Abs(strings.TrimSpace(rawKeyFile))
		if absErr != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_KEY_FILE %q: %w", rawKeyFile, absErr)
		}
		ownerKey, err = readOwnerKeyFile(path)
		if err != nil {
			return nil, fmt.Errorf("config: PACKETLOOM_KEY_FILE: %w", err)
		}
	}

	if envOnly {
		if projectID == "" {
			projectID = "default"
		}
		c.Projects = []Project{{ID: projectID}}
	}

	if len(ownerKey) > 0 && c.HasFeature(FeatureAuth) {
		if projectID != "" {
			if _, ok := c.Project(projectID); !ok {
				if len(c.Projects) == 0 {
					c.Projects = append(c.Projects, Project{ID: projectID})
				} else {
					return nil, fmt.Errorf("config: PACKETLOOM_PROJECT_ID %q is not a declared project", projectID)
				}
			}
		} else {
			switch len(c.Projects) {
			case 0:
				projectID = "default"
				c.Projects = append(c.Projects, Project{ID: projectID})
			case 1:
				projectID = c.Projects[0].ID
			default:
				return nil, errors.New("config: PACKETLOOM_PROJECT_ID is required when multiple projects are configured")
			}
		}
		c.OwnerKeyConfigured = true
		c.OwnerProjectID = projectID
		c.ProxyAuth = true
	}
	if !c.HasFeature(FeatureAuth) {
		c.OwnerKeyConfigured = false
		c.OwnerProjectID = ""
		return nil, nil
	}
	return ownerKey, nil
}

func parseOwnerKey(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("owner key is empty")
	}
	for _, b := range raw {
		if b < 0x21 || b > 0x7e {
			return nil, errors.New("owner key must be printable ASCII without whitespace/control characters")
		}
	}
	if len(raw) == 64 {
		if _, err := hex.DecodeString(string(raw)); err == nil {
			// The printable encoded value is the bearer secret clients send.
			return append([]byte(nil), raw...), nil
		}
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(string(raw)); err == nil {
			if len(decoded) >= 32 {
				return append([]byte(nil), raw...), nil
			}
			return nil, fmt.Errorf("owner key decodes to %d bytes; need at least 32", len(decoded))
		}
	}
	return nil, errors.New("owner key must be 64 hex chars or base64-encoded 32+ random bytes (use `packetloom keygen`)")
}

func readOwnerKeyFile(path string) ([]byte, error) {
	raw, err := readRegularFile(path, maxOwnerKeyFileBytes, true)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if len(raw) >= 2 && raw[len(raw)-2] == '\r' && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-2]
	} else if len(raw) >= 1 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	return parseOwnerKey(raw)
}

// readRegularFile opens path without following symlinks where supported,
// fstat()s the same descriptor, enforces regular file/size/optional POSIX 0600
// permissions, and returns the bounded content.
func readRegularFile(path string, maxBytes int64, strictPerm bool) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if strictPerm && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%q must not be accessible by group/other (mode %04o)", path, info.Mode().Perm())
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

// LoadOffline loads configuration for offline store commands (migrate,
// recover). It applies defaults/env and validates data directory, addresses,
// limits, projects and API hosts, but does not require listener security,
// owner keys, TLS or token files.
func LoadOffline(configPath string) (*Config, error) {
	lookup := os.LookupEnv
	if strings.TrimSpace(configPath) == "" {
		if v, ok := lookupTrim(lookup, "PACKETLOOM_CONFIG"); ok {
			configPath = v
		}
	}
	envOnly := strings.TrimSpace(configPath) == ""
	var cfg Config
	if envOnly {
		cfg = Default()
		cfg.EnvOnly = true
	} else {
		loaded, err := readConfigFile(configPath)
		if err != nil {
			return nil, err
		}
		cfg = *loaded
	}
	ownerKey, err := applyEnv(&cfg, lookup, envOnly, true)
	if err != nil {
		return nil, err
	}
	zeroBytes(ownerKey)
	if err := cfg.validateOffline(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// AddrIsLoopback reports whether a validated host:port listener address is
// bound to loopback (IPv4/IPv6 loopback or the literal "localhost"). Wildcard
// and hostnames are treated as non-loopback.
func AddrIsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// ParseClientCIDRs parses and canonicalizes client allowlist CIDRs. Empty
// entries, invalid prefixes and IPv4-mapped prefixes shorter than /96 are
// rejected.
func ParseClientCIDRs(values []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return nil, errors.New("empty CIDR element")
		}
		prefix, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		if prefix.Addr().Is4In6() {
			bits := prefix.Bits() - 96
			if bits < 0 {
				return nil, fmt.Errorf("%q: IPv4-mapped prefix length %d must be >= 96", raw, prefix.Bits())
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits)
		}
		canonical := prefix.Masked().String()
		if seen[canonical] {
			return nil, fmt.Errorf("duplicate CIDR %s", canonical)
		}
		seen[canonical] = true
		out = append(out, prefix.Masked())
	}
	return out, nil
}

// AllowedClientPrefixes returns the validated client CIDR allowlist.
func (c *Config) AllowedClientPrefixes() []netip.Prefix {
	return c.clientPrefixes
}

// ClientAllowed reports whether remote is allowed by the optional allowlist.
// Loopback is always allowed so internal replay and local healthchecks keep
// working even when remote client CIDRs are restricted.
func (c *Config) ClientAllowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	if len(c.clientPrefixes) == 0 {
		return true
	}
	for _, prefix := range c.clientPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// RemoteIP extracts the IP from an HTTP RemoteAddr value without trusting any
// forwarded headers. IPv6 zones are removed.
func RemoteIP(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

func (c *Config) validateTLS() error {
	if (strings.TrimSpace(c.TLSCertFile) == "") != (strings.TrimSpace(c.TLSKeyFile) == "") {
		return errors.New("config: tls_cert_file and tls_key_file must be set together")
	}
	if strings.TrimSpace(c.TLSCertFile) == "" {
		return nil
	}
	if !filepath.IsAbs(c.TLSCertFile) || !filepath.IsAbs(c.TLSKeyFile) {
		return errors.New("config: TLS cert/key paths must be absolute after resolution")
	}
	certPEM, err := readRegularFile(c.TLSCertFile, maxOwnerKeyFileBytes*16, false)
	if err != nil {
		return fmt.Errorf("config: TLS cert file: %w", err)
	}
	keyPEM, err := readRegularFile(c.TLSKeyFile, maxOwnerKeyFileBytes*4, true)
	if err != nil {
		return fmt.Errorf("config: TLS key file: %w", err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("config: load TLS cert/key: %w", err)
	}
	return nil
}
