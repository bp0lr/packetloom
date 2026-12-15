package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testTokenA = "token-aaaaaaaaaaaaaaaa"
	testTokenB = "token-bbbbbbbbbbbbbbbb"
)

type fixture struct {
	dir     string
	dataDir string
	tokenA  string
	tokenB  string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{
		dir:     dir,
		dataDir: filepath.Join(dir, "data"),
		tokenA:  filepath.Join(dir, "agent-a.token"),
		tokenB:  filepath.Join(dir, "agent-b.token"),
	}
	if err := os.MkdirAll(f.dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	writeSecret(t, f.tokenA, testTokenA)
	writeSecret(t, f.tokenB, testTokenB)
	return f
}

func writeSecret(t *testing.T, path, token string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write secret %s: %v", path, err)
	}
}

func (f *fixture) configMap() map[string]any {
	return map[string]any{
		"features":   []string{"auth", "scope", "redaction", "limits", "network_guard", "search", "context", "active"},
		"data_dir":   f.dataDir,
		"proxy_addr": "127.0.0.1:18090",
		"api_addr":   "127.0.0.1:18787",
		"identities": []any{
			map[string]any{
				"agent_id":    "agent-a",
				"project_id":  "proj-a",
				"token_file":  f.tokenA,
				"permissions": []string{"capture"},
				"identity":    "user-a",
			},
			map[string]any{
				"agent_id":    "agent-b",
				"project_id":  "proj-b",
				"token_file":  f.tokenB,
				"permissions": []string{"read", "raw"},
			},
		},
		"projects": []any{
			map[string]any{
				"id": "proj-a",
				"allowed_hosts": []any{
					map[string]any{"host": "fixture.test", "port": 443},
				},
				"allowed_cidrs": []string{"10.10.0.0/24"},
			},
			map[string]any{
				"id": "proj-b",
				"allowed_hosts": []any{
					map[string]any{"host": "Fixture.Test", "port": 443},
				},
			},
		},
		"shutdown_timeout": "10s",
	}
}

func (f *fixture) writeConfig(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	value := f.configMap()
	if mutate != nil {
		mutate(value)
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	path := filepath.Join(f.dir, "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoadValidAppliesDefaultsAndResolvesPaths(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, nil)

	cfg, auth, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if auth == nil {
		t.Fatal("Load returned nil Authenticator")
	}
	if cfg.Limits.QuotaBytes != DefaultQuotaBytes {
		t.Fatalf("quota default = %d, want %d", cfg.Limits.QuotaBytes, DefaultQuotaBytes)
	}
	if cfg.Limits.Retention.Std() != DefaultRetention {
		t.Fatalf("retention default = %s, want %s", cfg.Limits.Retention, DefaultRetention)
	}
	if cfg.ShutdownTimeout.Std() != 10*time.Second {
		t.Fatalf("shutdown timeout = %s, want 10s", cfg.ShutdownTimeout)
	}
	if got := cfg.Projects[1].AllowedHosts[0].Host; got != "fixture.test" {
		t.Fatalf("host not normalized: %q", got)
	}
	if got := cfg.Projects[0].AllowedCIDRs[0]; got != "10.10.0.0/24" {
		t.Fatalf("cidr not canonical: %q", got)
	}
	project, ok := cfg.Project("proj-b")
	if !ok || project.ID != "proj-b" {
		t.Fatalf("Project(proj-b) = %+v, %v", project, ok)
	}
}

func TestLoadResolvesRelativePaths(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["data_dir"] = "data"
		identities := m["identities"].([]any)
		for _, raw := range identities {
			cred := raw.(map[string]any)
			cred["token_file"] = filepath.Base(cred["token_file"].(string))
		}
	})

	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DataDir != f.dataDir {
		t.Fatalf("data_dir = %q, want %q", cfg.DataDir, f.dataDir)
	}
	if cfg.Identities[0].TokenFile != f.tokenA {
		t.Fatalf("token_file = %q, want %q", cfg.Identities[0].TokenFile, f.tokenA)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	for _, key := range []string{"unknown_setting", "passive_socket", "worker_token_file"} {
		f := newFixture(t)
		path := f.writeConfig(t, func(m map[string]any) {
			m[key] = true
		})
		if _, _, err := Load(path); err == nil {
			t.Fatalf("Load accepted unknown field %q", key)
		}
	}
}

func TestLoadRejectsInvalidLimit(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["limits"] = map[string]any{"max_body_bytes": 0}
	})
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "max_body_bytes") {
		t.Fatalf("Load error = %v, want max_body_bytes validation", err)
	}
}

func TestLoadRejectsUnknownPermission(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		identity := m["identities"].([]any)[0].(map[string]any)
		identity["permissions"] = []string{"capture", "superuser"}
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted an unknown permission")
	}
}

func TestLoadRejectsRawWithoutRead(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		identity := m["identities"].([]any)[0].(map[string]any)
		identity["permissions"] = []string{"raw"}
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted raw without read")
	}
}

func TestLoadRejectsMissingTokenFile(t *testing.T) {
	f := newFixture(t)
	missing := filepath.Join(f.dir, "absent.token")
	path := f.writeConfig(t, func(m map[string]any) {
		identity := m["identities"].([]any)[0].(map[string]any)
		identity["token_file"] = missing
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted a missing token file")
	}
}

func TestLoadRejectsDuplicateToken(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		identity := m["identities"].([]any)[1].(map[string]any)
		identity["token_file"] = f.tokenA
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted a duplicate token")
	}
}

func TestLoadRejectsUnknownProjectReference(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		identity := m["identities"].([]any)[0].(map[string]any)
		identity["project_id"] = "proj-missing"
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted a credential referencing an unknown project")
	}
}

func TestLoadRejectsDuplicateProject(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		projects := m["projects"].([]any)
		projects[1].(map[string]any)["id"] = "proj-a"
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted a duplicate project id")
	}
}

func TestLoadCanonicalizesAllowedCIDRs(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		projects := m["projects"].([]any)
		projects[0].(map[string]any)["allowed_cidrs"] = []string{
			"10.10.0.55/24",
			"2001:db8::/32",
			"::ffff:172.16.0.0/108",
		}
	})
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"10.10.0.0/24", "2001:db8::/32", "172.16.0.0/12"}
	for i, value := range cfg.Projects[0].AllowedCIDRs {
		if value != want[i] {
			t.Fatalf("allowed_cidrs[%d] = %q, want %q", i, value, want[i])
		}
	}
}

func TestLoadRejectsInvalidDestinationLimits(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "invalid cidr",
			mutate: func(m map[string]any) {
				projects := m["projects"].([]any)
				projects[0].(map[string]any)["allowed_cidrs"] = []string{"10.0.0.0/33"}
			},
		},
		{
			name: "duplicate cidr",
			mutate: func(m map[string]any) {
				projects := m["projects"].([]any)
				projects[0].(map[string]any)["allowed_cidrs"] = []string{"10.10.0.0/24", "10.10.0.55/24"}
			},
		},
		{
			name: "mapped cidr too short",
			mutate: func(m map[string]any) {
				projects := m["projects"].([]any)
				projects[0].(map[string]any)["allowed_cidrs"] = []string{"::ffff:10.0.0.0/95"}
			},
		},
		{
			name: "zero port",
			mutate: func(m map[string]any) {
				projects := m["projects"].([]any)
				hosts := projects[1].(map[string]any)["allowed_hosts"].([]any)
				hosts[0].(map[string]any)["port"] = 0
			},
		},
		{
			name: "wildcard host",
			mutate: func(m map[string]any) {
				projects := m["projects"].([]any)
				hosts := projects[1].(map[string]any)["allowed_hosts"].([]any)
				hosts[0].(map[string]any)["host"] = "*.test"
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			path := f.writeConfig(t, tc.mutate)
			if _, _, err := Load(path); err == nil {
				t.Fatalf("Load accepted %s", tc.name)
			}
		})
	}
}

func TestLoadValidatesAPIAllowedHosts(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["api_allowed_hosts"] = []string{"PacketLoom:8787", "127.0.0.1:18787", "[::1]:8787"}
	})
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []string{"packetloom:8787", "127.0.0.1:18787", "[::1]:8787"}
	for index, value := range cfg.APIAllowedHosts {
		if value != want[index] {
			t.Fatalf("api_allowed_hosts[%d] = %q, want %q", index, value, want[index])
		}
	}
}

func TestLoadRejectsUnsafeAPIAllowedHosts(t *testing.T) {
	f := newFixture(t)
	cases := []string{"", "*", "0.0.0.0:8787", "::", ":8787", "https://packetloom",
		"user@packetloom", "packetloom/path", "[::1]:0"}
	for _, entry := range cases {
		path := f.writeConfig(t, func(m map[string]any) {
			m["api_allowed_hosts"] = []string{entry}
		})
		if _, _, err := Load(path); err == nil {
			t.Fatalf("Load accepted api_allowed_hosts entry %q", entry)
		}
	}
}

func TestLoadRejectsDuplicateAPIAllowedHosts(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["api_allowed_hosts"] = []string{"packetloom:8787", "PacketLoom:8787"}
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted duplicate api_allowed_hosts entries")
	}
}

func TestLoadRejectsIdenticalListenAddresses(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["api_addr"] = m["proxy_addr"]
	})
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load accepted identical proxy/api addresses")
	}
}
