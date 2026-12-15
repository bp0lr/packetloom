// Package config loads, validates and authenticates Packetloom configuration.
//
// The file is strict JSON (no unknown keys). Relative paths are resolved
// against the file's directory. Config is serializable and contains no
// secrets; Authenticator stores only hashes in memory and compares in constant
// time. See the API contract §3.
package config

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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
	"time"
)

// Defaults from contract§6. There are no default credentials.
const (
	DefaultProxyAddr = "0.0.0.0:18080"
	DefaultAPIAddr   = "0.0.0.0:18081"

	DefaultMaxConcurrentCaptures       = 512
	DefaultAdmissionQueue              = 1024
	DefaultAPIReaders                  = 32
	DefaultMaxBodyBytes          int64 = 16 << 20
	DefaultMaxWSMessageBytes     int64 = 1 << 20
	DefaultQuotaBytes            int64 = 10 << 30
	DefaultContextMaxBytes       int64 = 64 << 10
	DefaultRetention                   = 7 * 24 * time.Hour
	DefaultShutdownTimeout             = 30 * time.Second
	DefaultSearchMaxBytesPerSide int64 = 16 << 10
	DefaultActiveRPS                   = 50
	DefaultActiveBurst                 = 100
	DefaultActiveConcurrency           = 16

	// Config.Durability values.
	DurabilityFast = "fast"
	DurabilityFull = "full"

	// Config.Redaction values.
	RedactionOn  = "on"
	RedactionOff = "off"
)

// Config is the service's serializable configuration.
type Config struct {
	// Features selects the optional proxy capabilities. Omitted uses
	// core+search; an explicit empty list enables core only.
	Features  []string `json:"features,omitempty"`
	DataDir   string   `json:"data_dir"`
	ProxyAddr string   `json:"proxy_addr"`
	APIAddr   string   `json:"api_addr"`
	// APIAllowedHosts are the exact Host values accepted by the API.
	// Each entry is host or host:port (IPv6 in brackets when it has a port).
	// Empty keeps the service's concrete loopback/host default.
	APIAllowedHosts []string     `json:"api_allowed_hosts,omitempty"`
	Identities      []Credential `json:"identities"`
	Projects        []Project    `json:"projects"`
	Limits          Limits       `json:"limits"`
	UpstreamCAFile  string       `json:"upstream_ca_file,omitempty"`
	ShutdownTimeout Duration     `json:"shutdown_timeout"`
	// Durability: "fast" (default, synchronous=NORMAL without blob fsync) or
	// "full" (synchronous=FULL and fsync every blob).
	Durability string `json:"durability,omitempty"`
	// PanelAutoLogin makes the /ui/ panel enter without asking for a token: the
	// server hands it an in-memory token with read+raw on the first project.
	// Anyone who reaches the API can see the whole corpus: use only with the
	// API on loopback or an internal network.
	PanelAutoLogin bool `json:"panel_auto_login,omitempty"`
	// Redaction: "on" (default) masks cookies/tokens/values in views without
	// raw; "off" turns off all redaction and gives implicit raw to every token
	// with read. Personal use: any reader agent sees the full evidence.
	Redaction string `json:"redaction,omitempty"`
	// CaptureIDHeader adds X-Packetloom-Capture-Id to every response the proxy
	// delivers to the client (not persisted). nil = true.
	CaptureIDHeader *bool `json:"capture_id_header,omitempty"`
	// ProxyAuth requires Proxy-Authorization (Basic, password = token with
	// capture permission) on the proxy. Default false: internal use without
	// credentials; traffic without a valid token is captured into
	// AnonymousProject and the Basic username (if present) still sets the
	// session. A valid token retains its identity (e.g. internal replay).
	ProxyAuth bool `json:"proxy_auth,omitempty"`
	// AnonymousProject is the project for credential-less captures when
	// ProxyAuth is false. Empty = first declared project.
	AnonymousProject string `json:"anonymous_project,omitempty"`
	// UpstreamInsecurePrivate accepts self-signed certificates only for
	// destinations with a private/loopback/link-local IP (LAN hosts). nil =
	// true (internal use); false requires verification on the LAN too.
	UpstreamInsecurePrivate *bool `json:"upstream_insecure_private,omitempty"`
	// UpstreamInsecure accepts any upstream certificate (self-signed, expired,
	// wrong host) on any destination, public or private. nil = true: it does not
	// validate upstream certificates; packetloom does not cut connections over
	// TLS. false verifies again (and applies UpstreamInsecurePrivate).
	UpstreamInsecure *bool `json:"upstream_insecure,omitempty"`
	// AllowedClients restricts remote proxy/API clients by CIDR. Empty allows
	// all clients. Loopback is always allowed for internal replay/healthchecks.
	AllowedClients []string `json:"allowed_clients,omitempty"`
	// TLSCertFile/TLSKeyFile enable TLS on the API listener and HTTPS-proxy
	// mode on the proxy listener. Both must be set together.
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
	// Runtime-only fields (never serialized): owner key presence/project and
	// env-only marker used by validation.
	OwnerKeyConfigured bool   `json:"-"`
	OwnerProjectID     string `json:"-"`
	EnvOnly            bool   `json:"-"`
	clientPrefixes     []netip.Prefix
	featureFlags       Features
	featuresExplicit   bool
	featuresResolved   bool
	redactionDeclared  bool
	scopeDeclared      bool
	limitsDeclaredKeys map[string]bool
}

// UpstreamInsecureEnabled resolves the default of UpstreamInsecure.
func (c *Config) UpstreamInsecureEnabled() bool {
	return c.UpstreamInsecure == nil || *c.UpstreamInsecure
}

// UpstreamInsecurePrivateEnabled resolves the default of UpstreamInsecurePrivate.
func (c *Config) UpstreamInsecurePrivateEnabled() bool {
	return c.UpstreamInsecurePrivate == nil || *c.UpstreamInsecurePrivate
}

// AnonymousProjectID resolves the project for credential-less captures.
func (c *Config) AnonymousProjectID() string {
	if c.AnonymousProject != "" {
		return c.AnonymousProject
	}
	if len(c.Projects) > 0 {
		return c.Projects[0].ID
	}
	return ""
}

// CaptureIDHeaderEnabled resolves the default of CaptureIDHeader.
func (c *Config) CaptureIDHeaderEnabled() bool {
	return c.CaptureIDHeader == nil || *c.CaptureIDHeader
}

// Credential is a static agent identity. The token lives in TokenFile; it is
// never serialized in Config.
type Credential struct {
	AgentID     string        `json:"agent_id"`
	ProjectID   string        `json:"project_id"`
	TokenFile   string        `json:"token_file"`
	Permissions PermissionSet `json:"permissions"`
	// Identity is an explicit, optional HTTP identity for this credential
	// (lab A/B pair). It is never used if undeclared and is never derived from
	// AgentID.
	Identity string `json:"identity,omitempty"`
}

// Project is a project and its declared destination limits. Both filters are
// opt-in: empty AllowedHosts does not restrict host or port and empty
// AllowedCIDRs does not restrict addresses; with both empty the project allows
// any destination. If both are declared, both must be satisfied (AND).
// The effective check belongs to capture, which validates IPs on dial.
type Project struct {
	ID string `json:"id"`
	// AllowedHosts is the exact host+port allowlist. Empty (or absent) does not
	// restrict destinations; it does not require a CIDR for private hosts.
	AllowedHosts []AllowedHost `json:"allowed_hosts"`
	// AllowedCIDRs restricts all destination IPs (literals or DNS-resolved) to
	// these networks. Empty (or absent) does not restrict addresses.
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
	// AllowPrivate allows loopback, link-local, private (RFC1918, ULA, CGNAT)
	// and multicast destinations when the project declares no lists. With
	// explicit lists, the lists govern and this flag does not apply.
	AllowPrivate bool `json:"allow_private,omitempty"`
}

// AllowedHost is an exact host+port authorization, without wildcards.
type AllowedHost struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// Limits contains the initial operational limits.
type Limits struct {
	MaxConcurrentCaptures int      `json:"max_concurrent_captures"`
	AdmissionQueue        int      `json:"admission_queue"`
	APIReaders            int      `json:"api_readers"`
	MaxBodyBytes          int64    `json:"max_body_bytes"`
	MaxWSMessageBytes     int64    `json:"max_ws_message_bytes"`
	QuotaBytes            int64    `json:"quota_bytes"`
	ContextMaxBytes       int64    `json:"context_max_bytes"`
	Retention             Duration `json:"retention"`
	// SearchMaxBytesPerSide bounds the text indexed per side (request/response)
	// in full-text search.
	SearchMaxBytesPerSide int64 `json:"search_max_bytes_per_side,omitempty"`
	// ActiveRPS/ActiveBurst/ActiveConcurrency limit replay and probes per
	// (agent, session).
	ActiveRPS         int `json:"active_rps,omitempty"`
	ActiveBurst       int `json:"active_burst,omitempty"`
	ActiveConcurrency int `json:"active_concurrency,omitempty"`
}

// Default returns a configuration with PLAN defaults. data_dir, identities
// and projects are left empty and are required.
func Default() Config {
	return Config{
		ProxyAddr:       DefaultProxyAddr,
		APIAddr:         DefaultAPIAddr,
		Durability:      DurabilityFast,
		ShutdownTimeout: Duration(DefaultShutdownTimeout),
	}
}

// defaultPolicyLimits returns the policy limits used when the limits feature
// is enabled and a value is not configured.
func defaultPolicyLimits() Limits {
	return Limits{
		MaxConcurrentCaptures: DefaultMaxConcurrentCaptures,
		AdmissionQueue:        DefaultAdmissionQueue,
		APIReaders:            DefaultAPIReaders,
		MaxBodyBytes:          DefaultMaxBodyBytes,
		MaxWSMessageBytes:     DefaultMaxWSMessageBytes,
		QuotaBytes:            DefaultQuotaBytes,
		ContextMaxBytes:       DefaultContextMaxBytes,
		Retention:             Duration(DefaultRetention),
		SearchMaxBytesPerSide: DefaultSearchMaxBytesPerSide,
		ActiveRPS:             DefaultActiveRPS,
		ActiveBurst:           DefaultActiveBurst,
		ActiveConcurrency:     DefaultActiveConcurrency,
	}
}

// Load reads the file, applies defaults, resolves relative paths against the
// file's directory, validates everything and loads tokens into an
// Authenticator. An error leaves Config and Authenticator nil.
func Load(path string) (*Config, *Authenticator, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, errors.New("config: empty config path")
	}
	cfg, err := readConfigFile(path)
	if err != nil {
		return nil, nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	auth, err := buildAuthenticatorWithKey(cfg, nil)
	if err != nil {
		return nil, nil, err
	}
	return cfg, auth, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra json.RawMessage
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("config: trailing data after top-level JSON object")
	}
	return err
}

// resolvePaths converts relative paths to absolute using the configuration
// file's directory as base.
func (c *Config) resolvePaths(base string) {
	resolve := func(p *string) {
		if *p == "" {
			return
		}
		if !filepath.IsAbs(*p) {
			*p = filepath.Join(base, *p)
		}
		*p = filepath.Clean(*p)
	}
	resolve(&c.DataDir)
	resolve(&c.UpstreamCAFile)
	resolve(&c.TLSCertFile)
	resolve(&c.TLSKeyFile)
	for i := range c.Identities {
		resolve(&c.Identities[i].TokenFile)
	}
}

// Project returns a copy of the project by ID.
func (c *Config) Project(id string) (Project, bool) {
	for i := range c.Projects {
		if c.Projects[i].ID == id {
			return c.Projects[i], true
		}
	}
	return Project{}, false
}

// Validate checks paths, addresses, limits, projects, credentials and declared
// scopes. It requires absolute paths (Load already resolves them).
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config: nil configuration")
	}
	if err := c.resolveFeatures(); err != nil {
		return err
	}
	if err := c.validateFeatureConfig(); err != nil {
		return err
	}
	if err := c.validatePaths(); err != nil {
		return err
	}
	if err := c.validateAddresses(); err != nil {
		return err
	}
	if err := c.validateRuntimeSettings(); err != nil {
		return err
	}
	if c.HasFeature(FeatureNetworkGuard) {
		if err := c.validateAPIAllowedHosts(); err != nil {
			return err
		}
		if !AddrIsLoopback(c.APIAddr) && len(c.APIAllowedHosts) == 0 {
			return errors.New("config: api_allowed_hosts is required for a non-loopback API listener when network_guard is enabled")
		}
		prefixes, err := ParseClientCIDRs(c.AllowedClients)
		if err != nil {
			return fmt.Errorf("config: allowed_clients: %w", err)
		}
		c.clientPrefixes = prefixes
	} else {
		c.clientPrefixes = nil
	}
	if err := c.validateProjects(); err != nil {
		return err
	}
	if c.HasFeature(FeatureAuth) {
		if err := c.validateIdentities(); err != nil {
			return err
		}
	} else if len(c.Identities) > 0 {
		return errors.New("config: identities require feature \"auth\"")
	}
	if c.AnonymousProject != "" {
		found := false
		for _, project := range c.Projects {
			found = found || project.ID == c.AnonymousProject
		}
		if !found {
			return fmt.Errorf("config: anonymous_project %q is not a declared project", c.AnonymousProject)
		}
	}
	if !c.HasFeature(FeatureAuth) && len(c.Projects) > 1 && c.AnonymousProject == "" {
		return errors.New("config: anonymous_project is required when multiple projects are configured with auth disabled")
	}
	return nil
}

// validateOffline validates configuration needed by offline store maintenance
// commands without requiring runtime secrets, listener TLS files or credentials.
func (c *Config) validateOffline() error {
	if c == nil {
		return errors.New("config: nil configuration")
	}
	if err := c.resolveFeatures(); err != nil {
		return err
	}
	if err := c.validateFeatureConfigMode(false); err != nil {
		return err
	}
	if err := c.validatePaths(); err != nil {
		return err
	}
	if err := c.validateAddresses(); err != nil {
		return err
	}
	if err := c.validateRuntimeSettings(); err != nil {
		return err
	}
	if c.HasFeature(FeatureNetworkGuard) {
		if err := c.validateAPIAllowedHosts(); err != nil {
			return err
		}
		prefixes, err := ParseClientCIDRs(c.AllowedClients)
		if err != nil {
			return fmt.Errorf("config: allowed_clients: %w", err)
		}
		c.clientPrefixes = prefixes
	} else {
		c.clientPrefixes = nil
	}
	if err := c.validateProjects(); err != nil {
		return err
	}
	if len(c.Identities) > 0 {
		if err := c.validateIdentities(); err != nil {
			return err
		}
	}
	if c.AnonymousProject != "" {
		found := false
		for _, project := range c.Projects {
			found = found || project.ID == c.AnonymousProject
		}
		if !found {
			return fmt.Errorf("config: anonymous_project %q is not a declared project", c.AnonymousProject)
		}
	}
	if !c.HasFeature(FeatureAuth) && len(c.Projects) > 1 && c.AnonymousProject == "" {
		return errors.New("config: anonymous_project is required when multiple projects are configured with auth disabled")
	}
	return nil
}

func (c *Config) validateRuntimeSettings() error {
	switch c.Durability {
	case "":
		c.Durability = DurabilityFast
	case DurabilityFast, DurabilityFull:
	default:
		return fmt.Errorf("config: durability %q must be \"fast\" or \"full\"", c.Durability)
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("config: shutdown_timeout must be > 0")
	}
	return nil
}

func (c *Config) validatePaths() error {
	if strings.TrimSpace(c.DataDir) == "" {
		return errors.New("config: data_dir is required")
	}
	if !filepath.IsAbs(c.DataDir) {
		return fmt.Errorf("config: data_dir %q must be absolute after resolution", c.DataDir)
	}
	info, err := os.Stat(c.DataDir)
	if err != nil {
		return fmt.Errorf("config: data_dir %q: %w", c.DataDir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("config: data_dir %q is not a directory", c.DataDir)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("config: data_dir %q must not be group/world writable (mode %04o)", c.DataDir, info.Mode().Perm())
	}

	if c.UpstreamCAFile != "" {
		if !filepath.IsAbs(c.UpstreamCAFile) {
			return fmt.Errorf("config: upstream_ca_file %q must be absolute after resolution", c.UpstreamCAFile)
		}
		if err := validatePEMCertificates(c.UpstreamCAFile); err != nil {
			return err
		}
	}
	return nil
}

func validatePEMCertificates(path string) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- config-referenced CA/upstream certificate path
	if err != nil {
		return fmt.Errorf("config: upstream_ca_file %q: %w", path, err)
	}
	count := 0
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("config: upstream_ca_file %q contains an invalid certificate: %w", path, err)
		}
		count++
	}
	if count == 0 {
		return fmt.Errorf("config: upstream_ca_file %q has no PEM CERTIFICATE", path)
	}
	return nil
}

func (c *Config) validateAddresses() error {
	if err := validateAddr("proxy_addr", c.ProxyAddr); err != nil {
		return err
	}
	if err := validateAddr("api_addr", c.APIAddr); err != nil {
		return err
	}
	if c.ProxyAddr == c.APIAddr {
		return errors.New("config: proxy_addr and api_addr must differ")
	}
	return nil
}

func validateAddr(name, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return fmt.Errorf("config: %s is required", name)
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("config: %s %q must be host:port: %w", name, addr, err)
	}
	if host == "" {
		return fmt.Errorf("config: %s %q must name a concrete host (empty host binds every interface)", name, addr)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("config: %s %q has an invalid port", name, addr)
	}
	return nil
}

func (c *Config) validateAPIAllowedHosts() error {
	// Empty keeps the concrete loopback/host default applied by the service;
	// no wildcards are injected.
	if len(c.APIAllowedHosts) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(c.APIAllowedHosts))
	for i := range c.APIAllowedHosts {
		normalized, err := normalizeAllowedHost(c.APIAllowedHosts[i])
		if err != nil {
			return fmt.Errorf("config: api_allowed_hosts[%d]: %w", i, err)
		}
		if seen[normalized] {
			return fmt.Errorf("config: duplicate api_allowed_hosts entry %q", normalized)
		}
		seen[normalized] = true
		c.APIAllowedHosts[i] = normalized
	}
	return nil
}

// normalizeAllowedHost validates an exact host or host:port entry and
// normalizes it to lowercase/canonical form. It rejects wildcards, URLs,
// paths, userinfo and IPv6 zones; it does not resolve DNS.
func normalizeAllowedHost(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("must not be empty")
	}
	if strings.ContainsAny(value, " \t\r\n/*?#@%\\") {
		return "", fmt.Errorf("%q must be an exact host or host:port (no wildcard, URL, path, userinfo or zone)", raw)
	}
	if strings.HasPrefix(value, "[") {
		if host, portText, err := net.SplitHostPort(value); err == nil {
			return normalizeAllowedHostPort(host, portText)
		}
		if strings.HasSuffix(value, "]") && len(value) > 2 {
			return normalizeAllowedHostOnly(value[1 : len(value)-1])
		}
		return "", fmt.Errorf("%q has an invalid bracketed host", raw)
	}
	if host, portText, err := net.SplitHostPort(value); err == nil {
		return normalizeAllowedHostPort(host, portText)
	}
	return normalizeAllowedHostOnly(value)
}

func normalizeAllowedHostOnly(host string) (string, error) {
	normalized, err := normalizeHost(host)
	if err != nil {
		return "", err
	}
	if ip, err := netip.ParseAddr(normalized); err == nil && ip.IsUnspecified() {
		return "", fmt.Errorf("host %q is an unspecified address (wildcard bind), not an exact host", host)
	}
	return normalized, nil
}

func normalizeAllowedHostPort(host, portText string) (string, error) {
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("port %q is outside 1..65535", portText)
	}
	normalized, err := normalizeAllowedHostOnly(host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(normalized, strconv.Itoa(port)), nil
}

func (c *Config) validateUnlimitedConfig() error {
	if c.hasDeclaredPolicyLimits() {
		return errors.New("config: policy limit fields require feature \"limits\" (0/omitted means unlimited)")
	}
	if c.hasPolicyLimits() {
		return errors.New("config: limit fields require feature \"limits\" (0/omitted means unlimited)")
	}
	l := c.Limits
	if l.APIReaders < 0 || l.ContextMaxBytes < 0 || l.SearchMaxBytesPerSide < 0 {
		return errors.New("config: technical limit fields must be >= 0")
	}
	return nil
}

func (c *Config) validateLimits() error {
	l := c.Limits
	if l.MaxConcurrentCaptures < 1 {
		return errors.New("config: limits.max_concurrent_captures must be >= 1")
	}
	if l.AdmissionQueue < 1 {
		return errors.New("config: limits.admission_queue must be >= 1")
	}
	if l.APIReaders < 1 {
		return errors.New("config: limits.api_readers must be >= 1")
	}
	if l.MaxBodyBytes < 1 {
		return errors.New("config: limits.max_body_bytes must be >= 1")
	}
	if l.MaxWSMessageBytes < 1 {
		return errors.New("config: limits.max_ws_message_bytes must be >= 1")
	}
	if l.QuotaBytes < 1 {
		return errors.New("config: limits.quota_bytes must be >= 1")
	}
	if l.ContextMaxBytes < 1 {
		return errors.New("config: limits.context_max_bytes must be >= 1")
	}
	if l.MaxBodyBytes > l.QuotaBytes {
		return errors.New("config: limits.max_body_bytes must not exceed limits.quota_bytes")
	}
	if l.MaxWSMessageBytes > l.QuotaBytes {
		return errors.New("config: limits.max_ws_message_bytes must not exceed limits.quota_bytes")
	}
	if l.Retention <= 0 {
		return errors.New("config: limits.retention must be > 0")
	}
	if l.SearchMaxBytesPerSide < 0 || l.ActiveRPS < 0 || l.ActiveBurst < 0 || l.ActiveConcurrency < 0 {
		return errors.New("config: limits.search_max_bytes_per_side/active_* must be >= 0")
	}
	return nil
}

// EffectiveAPIReaders returns the configured reader pool size or the technical
// default when unset. This is a technical guardrail independent of limits.
func (c *Config) EffectiveAPIReaders() int {
	if c != nil && c.Limits.APIReaders > 0 {
		return c.Limits.APIReaders
	}
	return DefaultAPIReaders
}

// EffectiveContextMaxBytes returns the context pack budget default.
func (c *Config) EffectiveContextMaxBytes() int64 {
	if c != nil && c.Limits.ContextMaxBytes > 0 {
		return c.Limits.ContextMaxBytes
	}
	return DefaultContextMaxBytes
}

// EffectiveSearchMaxBytesPerSide returns the FTS indexing budget default.
func (c *Config) EffectiveSearchMaxBytesPerSide() int64 {
	if c != nil && c.Limits.SearchMaxBytesPerSide > 0 {
		return c.Limits.SearchMaxBytesPerSide
	}
	return DefaultSearchMaxBytesPerSide
}

func (c *Config) validateProjects() error {
	if len(c.Projects) == 0 {
		return errors.New("config: at least one project is required")
	}
	seenProjects := make(map[string]bool, len(c.Projects))
	for i := range c.Projects {
		project := &c.Projects[i]
		if !validID(project.ID) {
			return fmt.Errorf("config: projects[%d].id %q is invalid (1..128 chars of [A-Za-z0-9._:-])", i, project.ID)
		}
		if seenProjects[project.ID] {
			return fmt.Errorf("config: duplicate project id %q", project.ID)
		}
		seenProjects[project.ID] = true

		seenHosts := make(map[string]bool, len(project.AllowedHosts))
		for j := range project.AllowedHosts {
			allowed := &project.AllowedHosts[j]
			host, err := normalizeHost(allowed.Host)
			if err != nil {
				return fmt.Errorf("config: projects[%d].allowed_hosts[%d]: %w", i, j, err)
			}
			if allowed.Port < 1 || allowed.Port > 65535 {
				return fmt.Errorf("config: projects[%d].allowed_hosts[%d].port %d is outside 1..65535", i, j, allowed.Port)
			}
			allowed.Host = host
			key := net.JoinHostPort(host, strconv.Itoa(allowed.Port))
			if seenHosts[key] {
				return fmt.Errorf("config: project %q repeats allowed host %s", project.ID, key)
			}
			seenHosts[key] = true
		}

		seenCIDRs := make(map[string]bool, len(project.AllowedCIDRs))
		for j := range project.AllowedCIDRs {
			raw := strings.TrimSpace(project.AllowedCIDRs[j])
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return fmt.Errorf("config: projects[%d].allowed_cidrs[%d] %q: %w", i, j, project.AllowedCIDRs[j], err)
			}
			// Same canonicalization as capture.normalizePrefix: an IPv4-mapped
			// prefix with length >= 96 is expressed as IPv4/bits-96 before
			// masking; a shorter one is an error, not another network.
			if prefix.Addr().Is4In6() {
				bits := prefix.Bits() - 96
				if bits < 0 {
					return fmt.Errorf("config: projects[%d].allowed_cidrs[%d] %q: IPv4-mapped prefix length %d must be >= 96", i, j, project.AllowedCIDRs[j], prefix.Bits())
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits)
			}
			canonical := prefix.Masked().String()
			if seenCIDRs[canonical] {
				return fmt.Errorf("config: project %q repeats allowed CIDR %s", project.ID, canonical)
			}
			seenCIDRs[canonical] = true
			project.AllowedCIDRs[j] = canonical
		}
	}
	return nil
}

func normalizeHost(host string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "", errors.New("host is empty")
	}
	if strings.ContainsAny(h, " \t\r\n/*@#?[]") {
		return "", fmt.Errorf("host %q must be a bare DNS name or IP literal (no scheme, wildcard, path or brackets)", host)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.String(), nil
	}
	if len(h) > 253 {
		return "", fmt.Errorf("host %q is too long", host)
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("host %q has an invalid label", host)
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", fmt.Errorf("host %q has an invalid character %q", host, r)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("host %q has a label starting or ending with '-'", host)
		}
	}
	return h, nil
}

func (c *Config) validateIdentities() error {
	if len(c.Identities) == 0 {
		if c.OwnerKeyConfigured || c.EnvOnly {
			return nil
		}
		return errors.New("config: at least one identity is required")
	}
	seenAgents := make(map[string]bool, len(c.Identities))
	for i := range c.Identities {
		cred := &c.Identities[i]
		if !validID(cred.AgentID) {
			return fmt.Errorf("config: identities[%d].agent_id %q is invalid (1..128 chars of [A-Za-z0-9._:-])", i, cred.AgentID)
		}
		if seenAgents[cred.AgentID] {
			return fmt.Errorf("config: duplicate agent_id %q", cred.AgentID)
		}
		if c.OwnerKeyConfigured && strings.EqualFold(cred.AgentID, "owner") {
			return fmt.Errorf("config: agent_id %q is reserved by the owner key", cred.AgentID)
		}
		seenAgents[cred.AgentID] = true
		if !validID(cred.ProjectID) {
			return fmt.Errorf("config: identities[%d].project_id %q is invalid", i, cred.ProjectID)
		}
		if _, ok := c.Project(cred.ProjectID); !ok {
			return fmt.Errorf("config: identities[%d] (%s) references unknown project %q", i, cred.AgentID, cred.ProjectID)
		}
		if cred.Permissions == 0 {
			return fmt.Errorf("config: identities[%d] (%s) must declare at least one permission", i, cred.AgentID)
		}
		if cred.Permissions.Has(PermissionRaw) && !cred.Permissions.Has(PermissionRead) {
			return fmt.Errorf("config: identities[%d] (%s): raw permission requires read", i, cred.AgentID)
		}
		if strings.TrimSpace(cred.Identity) == "" && cred.Identity != "" {
			return fmt.Errorf("config: identities[%d] (%s).identity must not be blank", i, cred.AgentID)
		}
		if len(cred.Identity) > 256 {
			return fmt.Errorf("config: identities[%d] (%s).identity exceeds 256 bytes", i, cred.AgentID)
		}
		for _, r := range cred.Identity {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("config: identities[%d] (%s).identity contains control characters", i, cred.AgentID)
			}
		}
		if strings.TrimSpace(cred.TokenFile) == "" {
			return fmt.Errorf("config: identities[%d] (%s).token_file is required", i, cred.AgentID)
		}
		if !filepath.IsAbs(cred.TokenFile) {
			return fmt.Errorf("config: identities[%d] (%s).token_file %q must be absolute after resolution", i, cred.AgentID, cred.TokenFile)
		}
	}
	return nil
}

func validID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}
