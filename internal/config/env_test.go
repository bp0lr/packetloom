package config

import (
	"encoding/base64"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

var testOwnerHexKey = strings.Repeat("0123456789abcdef", 4)

func envLookup(values map[string]string) EnvLookup {
	return func(name string) (string, bool) {
		v, ok := values[name]
		return v, ok
	}
}

func TestLoadServeEnvOnlyWithOwnerKey(t *testing.T) {
	dir := t.TempDir()
	cfg, auth, err := LoadServeWithEnv("", envLookup(map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "127.0.0.1:28080",
		"PACKETLOOM_API_ADDR":   "127.0.0.1:28081",
		"PACKETLOOM_FEATURES":   "auth,search",
		"PACKETLOOM_KEY":        testOwnerHexKey,
	}))
	if err != nil {
		t.Fatalf("LoadServeWithEnv: %v", err)
	}
	if !cfg.EnvOnly || !cfg.OwnerKeyConfigured || cfg.OwnerProjectID != "default" {
		t.Fatalf("cfg runtime = %+v", cfg)
	}
	if !cfg.ProxyAuth || cfg.PanelAutoLogin {
		t.Fatalf("proxy_auth=%v panel_auto_login=%v", cfg.ProxyAuth, cfg.PanelAutoLogin)
	}
	owner, err := auth.AuthenticateBearer("Bearer " + testOwnerHexKey)
	if err != nil {
		t.Fatalf("AuthenticateBearer owner: %v", err)
	}
	if owner.AgentID != "owner" || owner.ProjectID != "default" || !owner.Permits(PermissionAll) {
		t.Fatalf("owner principal = %+v", owner)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("session-a:"+testOwnerHexKey))
	docPrincipal, err := auth.AuthenticateBasic(basic)
	if err != nil || docPrincipal.AgentID != "owner" {
		t.Fatalf("AuthenticateBasic = %+v, %v", docPrincipal, err)
	}
	if _, err := auth.AuthenticateBearer("Bearer wrong"); err == nil {
		t.Fatal("wrong key must fail")
	}
}

func TestLoadServeEnvOnlyLoopbackWithoutKey(t *testing.T) {
	dir := t.TempDir()
	cfg, auth, err := LoadServeWithEnv("", envLookup(map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "127.0.0.1:28080",
		"PACKETLOOM_API_ADDR":   "127.0.0.1:28081",
	}))
	if err != nil {
		t.Fatalf("LoadServeWithEnv: %v", err)
	}
	if cfg.OwnerKeyConfigured || cfg.PanelAutoLogin || !cfg.HasFeature(FeatureSearch) || cfg.HasFeature(FeatureAuth) || len(cfg.Projects) != 1 || cfg.Projects[0].ID != "default" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if _, err := auth.AuthenticateBearer("Bearer anything"); err == nil {
		t.Fatal("no credentials configured; bearer must fail")
	}
}

func TestLoadServeNonLoopbackBareAndAuthFeature(t *testing.T) {
	dir := t.TempDir()
	base := map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "0.0.0.0:28080",
		"PACKETLOOM_API_ADDR":   "0.0.0.0:28081",
	}
	cfg, _, err := LoadServeWithEnv("", envLookup(base))
	if err != nil {
		t.Fatalf("bare non-loopback config must work: %v", err)
	}
	if cfg.HasFeature(FeatureAuth) {
		t.Fatal("bare default must not enable auth")
	}

	authEnv := map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "0.0.0.0:28080",
		"PACKETLOOM_API_ADDR":   "0.0.0.0:28081",
		"PACKETLOOM_FEATURES":   "auth,network_guard",
	}
	if _, _, err := LoadServeWithEnv("", envLookup(authEnv)); err == nil {
		t.Fatal("auth feature without credentials must fail")
	}
	authEnv["PACKETLOOM_KEY"] = testOwnerHexKey
	if _, _, err := LoadServeWithEnv("", envLookup(authEnv)); err == nil {
		t.Fatal("network_guard non-loopback API without api_allowed_hosts must fail")
	}
	authEnv["PACKETLOOM_API_ALLOWED_HOSTS"] = "packetloom.example:28081"
	if _, _, err := LoadServeWithEnv("", envLookup(authEnv)); err != nil {
		t.Fatalf("valid remote env config: %v", err)
	}
	authEnv["PACKETLOOM_PANEL_AUTOLOGIN"] = "true"
	if _, _, err := LoadServeWithEnv("", envLookup(authEnv)); err == nil {
		t.Fatal("panel auto-login must be rejected")
	}
}

func TestOwnerKeyFileValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "owner.key")
	if err := os.WriteFile(keyPath, []byte(testOwnerHexKey+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadServeWithEnv("", envLookup(map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "127.0.0.1:28080",
		"PACKETLOOM_API_ADDR":   "127.0.0.1:28081",
		"PACKETLOOM_FEATURES":   "auth",
		"PACKETLOOM_KEY_FILE":   keyPath,
	}))
	if err != nil || !cfg.OwnerKeyConfigured {
		t.Fatalf("LoadServeWithEnv key file: cfg=%+v err=%v", cfg, err)
	}
	both := map[string]string{
		"PACKETLOOM_DATA_DIR":   dir,
		"PACKETLOOM_PROXY_ADDR": "127.0.0.1:28080",
		"PACKETLOOM_API_ADDR":   "127.0.0.1:28081",
		"PACKETLOOM_FEATURES":   "auth",
		"PACKETLOOM_KEY":        testOwnerHexKey,
		"PACKETLOOM_KEY_FILE":   keyPath,
	}
	if _, _, err := LoadServeWithEnv("", envLookup(both)); err == nil {
		t.Fatal("both KEY and KEY_FILE must fail")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		fileOnly := map[string]string{
			"PACKETLOOM_DATA_DIR":   dir,
			"PACKETLOOM_PROXY_ADDR": "127.0.0.1:28080",
			"PACKETLOOM_API_ADDR":   "127.0.0.1:28081",
			"PACKETLOOM_FEATURES":   "auth",
			"PACKETLOOM_KEY_FILE":   keyPath,
		}
		if _, _, err := LoadServeWithEnv("", envLookup(fileOnly)); err == nil {
			t.Fatal("world-readable owner key file must fail")
		}
	}
	if _, err := parseOwnerKey([]byte("short")); err == nil {
		t.Fatal("short key must fail")
	}
	if _, err := parseOwnerKey([]byte(strings.Repeat("a", 64))); err != nil {
		t.Fatalf("64 hex chars are valid hex key material: %v", err)
	}
}

func TestAllowedClientsAndRemoteIP(t *testing.T) {
	prefixes, err := ParseClientCIDRs([]string{"203.0.113.0/24", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{clientPrefixes: prefixes}
	if !cfg.ClientAllowed(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("loopback must always be allowed")
	}
	if !cfg.ClientAllowed(netip.MustParseAddr("203.0.113.9")) {
		t.Fatal("allowed CIDR rejected")
	}
	if cfg.ClientAllowed(netip.MustParseAddr("198.51.100.1")) {
		t.Fatal("outside CIDR allowed")
	}
	if _, err := ParseClientCIDRs([]string{"203.0.113.0/24", "203.0.113.7/24"}); err == nil {
		t.Fatal("duplicate canonical CIDR must fail")
	}
	ip, ok := RemoteIP("[::ffff:203.0.113.9]:443")
	if !ok || ip.String() != "203.0.113.9" {
		t.Fatalf("RemoteIP = %v, %v", ip, ok)
	}
}

func TestOwnerKeyRejectsOwnerIdentity(t *testing.T) {
	f := newFixture(t)
	cfgPath := f.writeConfig(t, func(m map[string]any) {
		identities := m["identities"].([]any)
		identities[0].(map[string]any)["agent_id"] = "Owner"
	})
	_, _, err := LoadServeWithEnv("", envLookup(map[string]string{
		"PACKETLOOM_CONFIG":     cfgPath,
		"PACKETLOOM_KEY":        testOwnerHexKey,
		"PACKETLOOM_PROJECT_ID": "proj-a",
	}))
	if err == nil || !strings.Contains(err.Error(), "reserved by the owner key") {
		t.Fatalf("err = %v, want owner-key reserved identity rejection", err)
	}
}

func TestAddrIsLoopback(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080"} {
		if !AddrIsLoopback(addr) {
			t.Fatalf("%s should be loopback", addr)
		}
	}
	for _, addr := range []string{"0.0.0.0:8080", "[::]:8080", "192.168.1.10:8080"} {
		if AddrIsLoopback(addr) {
			t.Fatalf("%s should not be loopback", addr)
		}
	}
}
