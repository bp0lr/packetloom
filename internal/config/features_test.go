package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestNormalizeFeaturesDefaultsAndDependencies(t *testing.T) {
	cfg := Default()
	if err := cfg.resolveFeatures(); err != nil {
		t.Fatal(err)
	}
	if !cfg.HasFeature(FeatureCore) || !cfg.HasFeature(FeatureSearch) || cfg.HasFeature(FeatureAuth) {
		t.Fatalf("default features = %v", cfg.FeatureFlags().Names())
	}
	bits, err := normalizeFeatures([]string{})
	if err != nil || !bits.Has(FeatureCore) || bits.Has(FeatureSearch) {
		t.Fatalf("explicit empty features = %v, %v", bits.Names(), err)
	}
	bits, err = normalizeFeatures([]string{"SEARCH", "search", "core"})
	if err != nil || !bits.Has(FeatureCore) || !bits.Has(FeatureSearch) {
		t.Fatalf("dedupe features = %v, %v", bits.Names(), err)
	}
	if _, err := normalizeFeatures([]string{"connect_agent"}); err == nil {
		t.Fatal("connect_agent without auth must fail")
	}
	if _, err := normalizeFeatures([]string{"auth", "connect_agent"}); err != nil {
		t.Fatalf("connect_agent with auth: %v", err)
	}
	if _, err := normalizeFeatures([]string{"bogus"}); err == nil {
		t.Fatal("unknown feature must fail")
	}
}

func TestLegacyConfigRequiresExplicitFeatures(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		delete(m, "features")
	})
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "features is required") {
		t.Fatalf("Load legacy config err = %v", err)
	}
}

func TestTLSFeatureRequiresCertificatePair(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["features"] = append(m["features"].([]string), "tls")
	})
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "tls_cert_file") {
		t.Fatalf("Load tls without certs err = %v", err)
	}
}

func TestEnvEmptyFeaturesMeansCoreOnly(t *testing.T) {
	dir := t.TempDir()
	cfg, _, err := LoadServeWithEnv("", envLookup(map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "127.0.0.1:28080",
		"PACKETLOOM_API_ADDR":   "127.0.0.1:28081",
		"PACKETLOOM_FEATURES":   "",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasFeature(FeatureCore) || cfg.HasFeature(FeatureSearch) || cfg.HasFeature(FeatureAuth) {
		t.Fatalf("features = %v", cfg.FeatureFlags().Names())
	}
}

func TestOpenAccessProxyUsesUsernameSessionAndInternalToken(t *testing.T) {
	auth, err := buildAuthenticatorWithKey(&Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth.SetOpenAccess(OpenAccessPrincipal("default", FeatureCore|FeatureSearch|FeatureActive))
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("run-1:ignored-password"))
	p, err := auth.AuthenticateProxy(basic)
	if err != nil {
		t.Fatal(err)
	}
	if p.AgentID != "anonymous" || p.ProjectID != "default" || p.Session != "run-1" {
		t.Fatalf("open access principal = %+v", p)
	}
	if !p.Permits(PermissionCapture) || !p.Permits(PermissionRead) || !p.Permits(PermissionRaw) || !p.Permits(PermissionActive) || p.Permits(PermissionAdmin) {
		t.Fatalf("open access permissions = %v", p.Permissions)
	}
	if p, err := auth.AuthenticateProxy(""); err != nil || p.AgentID != "anonymous" || p.Session != "" {
		t.Fatalf("missing credentials principal = %+v, %v", p, err)
	}
	internal, err := auth.RegisterInternal("default")
	if err != nil {
		t.Fatal(err)
	}
	internalBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("run-2:"+internal))
	p, err = auth.AuthenticateProxy(internalBasic)
	if err != nil || !p.Internal || !p.Permits(PermissionCapture) {
		t.Fatalf("internal principal = %+v, %v", p, err)
	}
}

func TestLegacyRedactionAndScopePresenceRequireFeatures(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"redaction-off": func(m map[string]any) {
			delete(m, "features")
			m["redaction"] = "off"
		},
		"allow-private-false": func(m map[string]any) {
			delete(m, "features")
			projects := m["projects"].([]any)
			projects[0].(map[string]any)["allow_private"] = false
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := f.writeConfig(t, mutate)
			if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "features is required") {
				t.Fatalf("Load legacy %s err = %v", name, err)
			}
		})
	}
}

func TestInvalidRedactionRejectedWithFeatureOff(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["features"] = []string{"core", "search", "scope"}
		delete(m, "identities")
		m["redaction"] = "bogus"
	})
	if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "redaction") {
		t.Fatalf("Load invalid redaction err = %v", err)
	}
}

func TestTechnicalLimitsWorkWithLimitsOff(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["features"] = []string{"auth", "scope", "redaction", "network_guard"}
		m["limits"] = map[string]any{"api_readers": 64, "context_max_bytes": 32768}
	})
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load technical limits with limits off: %v", err)
	}
	if cfg.Limits.APIReaders != 64 || cfg.Limits.ContextMaxBytes != 32768 || cfg.Limits.QuotaBytes != 0 {
		t.Fatalf("limits = %+v", cfg.Limits)
	}
	policyPath := f.writeConfig(t, func(m map[string]any) {
		m["features"] = []string{"auth", "scope", "redaction", "network_guard"}
		m["limits"] = map[string]any{"max_body_bytes": 0}
	})
	if _, _, err := Load(policyPath); err == nil || !strings.Contains(err.Error(), "limits") {
		t.Fatalf("policy limit with limits off err = %v", err)
	}
}
