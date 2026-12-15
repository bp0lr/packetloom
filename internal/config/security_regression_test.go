package config

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

func TestExplicitScopeOffRejectsAllowPrivate(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["features"] = []string{"core", "search"}
		delete(m, "identities")
		m["projects"] = []any{map[string]any{"id": "lab", "allow_private": false}}
	})
	if _, _, err := Load(path); err == nil || !strings.Contains(err.Error(), "scope") {
		t.Fatalf("Load allow_private without scope err = %v", err)
	}
	path = f.writeConfig(t, func(m map[string]any) {
		m["features"] = []string{"core", "search"}
		delete(m, "identities")
		m["projects"] = []any{map[string]any{"id": "lab"}}
	})
	if _, _, err := Load(path); err != nil {
		t.Fatalf("Load bare project without scope: %v", err)
	}
}

func TestLoadOfflineDoesNotReadTLSOrSecrets(t *testing.T) {
	f := newFixture(t)
	path := f.writeConfig(t, func(m map[string]any) {
		m["features"] = []string{"core", "search", "auth", "tls", "scope", "redaction", "limits", "network_guard"}
		m["tls_cert_file"] = filepath.Join(f.dir, "missing.crt")
		m["tls_key_file"] = filepath.Join(f.dir, "missing.key")
	})
	if _, err := LoadOffline(path); err != nil {
		t.Fatalf("LoadOffline requires TLS secrets: %v", err)
	}
	if _, _, err := Load(path); err == nil {
		t.Fatal("Load must fail when TLS files are missing")
	}
}

func TestDynamicTokenExpiryIsRemoved(t *testing.T) {
	fixed := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	auth := &Authenticator{now: func() time.Time { return fixed }}
	token, err := NewRandomToken()
	if err != nil {
		t.Fatal(err)
	}
	auth.PutDynamic(DynamicToken{
		ID: "tok_exp", Digest: TokenDigest(token), AgentID: "agent", ProjectID: "proj",
		Permissions: PermissionRead, ExpiresAt: fixed.Add(time.Minute),
	})
	if ids := auth.RemoveExpiredDynamic(fixed); len(ids) != 0 {
		t.Fatalf("premature expiry = %v", ids)
	}
	if ids := auth.RemoveExpiredDynamic(fixed.Add(2 * time.Minute)); len(ids) != 1 || ids[0] != "tok_exp" {
		t.Fatalf("expired = %v", ids)
	}
	auth.now = func() time.Time { return fixed.Add(2 * time.Minute) }
	if _, err := auth.AuthenticateBearer("Bearer " + token); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatalf("expired token auth err = %v, want unauthenticated", err)
	}
}

func TestNormalizeSessionReservesOwner(t *testing.T) {
	cases := map[string]string{
		"owner":         "",
		"owner-run":     "owner-run",
		"anonymous":     "",
		"panel":         "",
		"packetloom":    "",
		"valid-session": "valid-session",
	}
	for in, want := range cases {
		if got := NormalizeSession(in); got != want {
			t.Fatalf("NormalizeSession(%q) = %q, want %q", in, got, want)
		}
	}
}
