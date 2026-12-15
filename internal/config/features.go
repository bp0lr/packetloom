package config

import (
	"fmt"
	"strings"
)

// Features is the bitmask of enabled proxy features. Core is always present.
type Features uint32

const (
	FeatureCore Features = 1 << iota
	FeatureSearch
	FeatureAuth
	FeatureTLS
	FeatureScope
	FeatureRedaction
	FeatureLimits
	FeatureContext
	FeatureActive
	FeatureNetworkGuard
	FeatureConnectAgent
)

// DefaultFeatures is the zero-configuration profile: bare capture plus search.
const DefaultFeatures = FeatureCore | FeatureSearch

var featureOrder = []struct {
	bit  Features
	name string
}{
	{FeatureCore, "core"},
	{FeatureSearch, "search"},
	{FeatureAuth, "auth"},
	{FeatureTLS, "tls"},
	{FeatureScope, "scope"},
	{FeatureRedaction, "redaction"},
	{FeatureLimits, "limits"},
	{FeatureContext, "context"},
	{FeatureActive, "active"},
	{FeatureNetworkGuard, "network_guard"},
	{FeatureConnectAgent, "connect_agent"},
}

var featureByName = func() map[string]Features {
	out := make(map[string]Features, len(featureOrder))
	for _, item := range featureOrder {
		out[item.name] = item.bit
	}
	return out
}()

// Has reports whether all bits in want are enabled.
func (f Features) Has(want Features) bool { return f&want == want }

// Names returns the enabled feature names in canonical order.
func (f Features) Names() []string {
	out := make([]string, 0, len(featureOrder))
	for _, item := range featureOrder {
		if f.Has(item.bit) {
			out = append(out, item.name)
		}
	}
	return out
}

func normalizeFeatures(values []string) (Features, error) {
	bits := FeatureCore
	seen := map[Features]bool{}
	for _, raw := range values {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			return 0, fmt.Errorf("config: features must not contain empty entries")
		}
		bit, ok := featureByName[name]
		if !ok {
			return 0, fmt.Errorf("config: unknown feature %q", name)
		}
		if seen[bit] {
			continue
		}
		seen[bit] = true
		bits |= bit
	}
	if bits.Has(FeatureConnectAgent) && !bits.Has(FeatureAuth) {
		return 0, fmt.Errorf("config: feature \"connect_agent\" requires feature \"auth\"")
	}
	return bits, nil
}

// resolveFeatures parses the configured feature list into its effective bitmask.
// Absent features use DefaultFeatures; an explicit empty list means core only.
func (c *Config) resolveFeatures() error {
	if c.featuresResolved {
		return nil
	}
	explicit := c.Features != nil
	values := c.Features
	if !explicit {
		values = []string{"core", "search"}
	}
	bits, err := normalizeFeatures(values)
	if err != nil {
		return err
	}
	c.featuresExplicit = explicit
	c.featuresResolved = true
	c.featureFlags = bits
	c.Features = bits.Names()
	return nil
}

func (c *Config) applyLimitDefaults() {
	d := defaultPolicyLimits()
	l := &c.Limits
	declared := c.limitsDeclaredKeys
	if l.MaxConcurrentCaptures == 0 && !declared["max_concurrent_captures"] {
		l.MaxConcurrentCaptures = d.MaxConcurrentCaptures
	}
	if l.AdmissionQueue == 0 && !declared["admission_queue"] {
		l.AdmissionQueue = d.AdmissionQueue
	}
	if l.APIReaders == 0 && !declared["api_readers"] {
		l.APIReaders = d.APIReaders
	}
	if l.MaxBodyBytes == 0 && !declared["max_body_bytes"] {
		l.MaxBodyBytes = d.MaxBodyBytes
	}
	if l.MaxWSMessageBytes == 0 && !declared["max_ws_message_bytes"] {
		l.MaxWSMessageBytes = d.MaxWSMessageBytes
	}
	if l.QuotaBytes == 0 && !declared["quota_bytes"] {
		l.QuotaBytes = d.QuotaBytes
	}
	if l.ContextMaxBytes == 0 && !declared["context_max_bytes"] {
		l.ContextMaxBytes = d.ContextMaxBytes
	}
	if l.Retention == 0 && !declared["retention"] {
		l.Retention = d.Retention
	}
	if l.SearchMaxBytesPerSide == 0 && !declared["search_max_bytes_per_side"] {
		l.SearchMaxBytesPerSide = d.SearchMaxBytesPerSide
	}
	if l.ActiveRPS == 0 && !declared["active_rps"] {
		l.ActiveRPS = d.ActiveRPS
	}
	if l.ActiveBurst == 0 && !declared["active_burst"] {
		l.ActiveBurst = d.ActiveBurst
	}
	if l.ActiveConcurrency == 0 && !declared["active_concurrency"] {
		l.ActiveConcurrency = d.ActiveConcurrency
	}
}

func isPolicyLimitKey(key string) bool {
	switch key {
	case "max_concurrent_captures", "admission_queue", "max_body_bytes", "max_ws_message_bytes",
		"quota_bytes", "retention", "active_rps", "active_burst", "active_concurrency":
		return true
	default:
		return false
	}
}

func (c *Config) hasDeclaredPolicyLimits() bool {
	for key := range c.limitsDeclaredKeys {
		if isPolicyLimitKey(key) {
			return true
		}
	}
	return false
}

// FeatureFlags returns the resolved feature bitmask. It is valid after Validate.
func (c *Config) FeatureFlags() Features {
	if c == nil {
		return 0
	}
	return c.featureFlags
}

// HasFeature reports whether the given feature is enabled.
func (c *Config) HasFeature(want Features) bool {
	return c != nil && c.featureFlags.Has(want)
}

func (c *Config) hasPolicyLimits() bool {
	l := c.Limits
	return l.MaxConcurrentCaptures != 0 || l.AdmissionQueue != 0 ||
		l.MaxBodyBytes != 0 || l.MaxWSMessageBytes != 0 ||
		l.QuotaBytes != 0 || l.Retention != 0 ||
		l.ActiveRPS != 0 || l.ActiveBurst != 0 || l.ActiveConcurrency != 0
}

func (c *Config) featurePolicyFields() []string {
	var required []string
	if len(c.Identities) > 0 || c.OwnerKeyConfigured || c.ProxyAuth || c.PanelAutoLogin {
		required = append(required, "auth")
	}
	if c.TLSCertFile != "" || c.TLSKeyFile != "" {
		required = append(required, "tls")
	}
	if c.Redaction == RedactionOn || c.redactionDeclared {
		required = append(required, "redaction")
	}
	if c.hasPolicyLimits() || c.hasDeclaredPolicyLimits() {
		required = append(required, "limits")
	}
	if len(c.AllowedClients) > 0 || len(c.APIAllowedHosts) > 0 {
		required = append(required, "network_guard")
	}
	if c.scopeDeclared {
		required = append(required, "scope")
	} else {
		for _, project := range c.Projects {
			if len(project.AllowedHosts) > 0 || len(project.AllowedCIDRs) > 0 {
				required = append(required, "scope")
				break
			}
		}
	}
	return required
}

// validateFeatureConfig rejects legacy settings when features are omitted and
// fields whose feature is disabled when features are explicit.
func (c *Config) validateFeatureConfig() error {
	return c.validateFeatureConfigMode(true)
}

func (c *Config) validateFeatureConfigMode(checkSecrets bool) error {
	if !c.featuresExplicit {
		if required := c.featurePolicyFields(); len(required) > 0 {
			return fmt.Errorf("config: features is required when legacy settings are present; enable: %s", strings.Join(dedupeStrings(required), ", "))
		}
	}
	if c.PanelAutoLogin {
		return fmt.Errorf("config: panel_auto_login is no longer supported; with auth OFF the panel is open, with auth ON it requires login")
	}
	if !c.HasFeature(FeatureAuth) {
		if c.OwnerKeyConfigured || len(c.Identities) > 0 || c.ProxyAuth {
			return fmt.Errorf("config: auth settings require feature \"auth\"")
		}
	}
	if !c.HasFeature(FeatureTLS) {
		if c.TLSCertFile != "" || c.TLSKeyFile != "" {
			return fmt.Errorf("config: TLS cert/key require feature \"tls\"")
		}
	} else if checkSecrets {
		if c.TLSCertFile == "" || c.TLSKeyFile == "" {
			return fmt.Errorf("config: feature \"tls\" requires tls_cert_file and tls_key_file")
		}
		if err := c.validateTLS(); err != nil {
			return err
		}
	}
	if !c.HasFeature(FeatureNetworkGuard) {
		if len(c.AllowedClients) > 0 || len(c.APIAllowedHosts) > 0 {
			return fmt.Errorf("config: allowed_clients/api_allowed_hosts require feature \"network_guard\"")
		}
	}
	if !c.HasFeature(FeatureScope) {
		if c.scopeDeclared {
			return fmt.Errorf("config: allow_private setting requires feature \"scope\"")
		}
		for i := range c.Projects {
			if len(c.Projects[i].AllowedHosts) > 0 || len(c.Projects[i].AllowedCIDRs) > 0 {
				return fmt.Errorf("config: projects[%d] destination filters require feature \"scope\"", i)
			}
		}
	}
	switch c.Redaction {
	case "", RedactionOn, RedactionOff:
	default:
		return fmt.Errorf("config: redaction %q must be \"on\" or \"off\"", c.Redaction)
	}
	if !c.HasFeature(FeatureRedaction) {
		if c.Redaction == RedactionOn {
			return fmt.Errorf("config: redaction=on requires feature \"redaction\"")
		}
		c.Redaction = RedactionOff
	} else {
		if c.Redaction == RedactionOff {
			return fmt.Errorf("config: redaction=off conflicts with feature \"redaction\"")
		}
		c.Redaction = RedactionOn
	}
	if !c.HasFeature(FeatureLimits) {
		if err := c.validateUnlimitedConfig(); err != nil {
			return err
		}
	} else {
		c.applyLimitDefaults()
		if err := c.validateLimits(); err != nil {
			return err
		}
	}
	if checkSecrets && c.HasFeature(FeatureAuth) && !c.OwnerKeyConfigured && len(c.Identities) == 0 {
		return fmt.Errorf("config: feature \"auth\" requires an owner key or at least one identity")
	}
	return nil
}

func dedupeStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
