package config

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/packetloom/packetloom/internal/model"
)

func loadAuth(t *testing.T) *Authenticator {
	t.Helper()
	f := newFixture(t)
	path := f.writeConfig(t, nil)
	_, auth, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return auth
}

func TestAuthenticateBearerIsolatesProjectsAndPermissions(t *testing.T) {
	auth := loadAuth(t)

	principalA, err := auth.AuthenticateBearer("Bearer " + testTokenA)
	if err != nil {
		t.Fatalf("authenticate agent-a: %v", err)
	}
	if principalA.AgentID != "agent-a" || principalA.ProjectID != "proj-a" {
		t.Fatalf("agent-a principal = %+v", principalA)
	}
	if !principalA.Permits(PermissionCapture) {
		t.Fatal("agent-a lost capture permission")
	}
	if principalA.Permits(PermissionRead) || principalA.Permits(PermissionRaw) {
		t.Fatalf("agent-a received permissions beyond its credential: %+v", principalA)
	}
	if principalA.Identity != "user-a" {
		t.Fatalf("declared identity = %q, want user-a", principalA.Identity)
	}
	if principalA.Identity == principalA.AgentID {
		t.Fatal("agent identity leaked into HTTP identity")
	}

	principalB, err := auth.AuthenticateBearer("bearer " + testTokenB)
	if err != nil {
		t.Fatalf("authenticate agent-b: %v", err)
	}
	if principalB.AgentID != "agent-b" || principalB.ProjectID != "proj-b" {
		t.Fatalf("agent-b principal = %+v", principalB)
	}
	if principalB.Permits(PermissionCapture) {
		t.Fatal("agent-b received capture permission")
	}
	if !principalB.Permits(PermissionRead) || !principalB.Permits(PermissionRaw) {
		t.Fatalf("agent-b permissions = %s", principalB.Permissions)
	}
	if principalB.Identity != "" {
		t.Fatalf("agent-b undeclared identity = %q, want empty", principalB.Identity)
	}
}

func TestAuthenticateRejectsUnknownAndCrossClassTokens(t *testing.T) {
	auth := loadAuth(t)

	if _, err := auth.AuthenticateBearer("Bearer token-zzzzzzzzzzzzzzzz"); !errors.Is(err, model.ErrUnauthenticated) {
		t.Fatalf("unknown bearer error = %v, want ErrUnauthenticated", err)
	}
}

func TestAuthenticateProxyUsesPasswordAndIgnoresUsername(t *testing.T) {
	auth := loadAuth(t)
	encoded := base64.StdEncoding.EncodeToString([]byte("ignored-user:" + testTokenB))

	principal, err := auth.AuthenticateProxy("Basic " + encoded)
	if err != nil {
		t.Fatalf("proxy auth: %v", err)
	}
	if principal.AgentID != "agent-b" || principal.ProjectID != "proj-b" {
		t.Fatalf("proxy principal = %+v", principal)
	}
}

func TestAuthenticateRejectsMalformedCredentials(t *testing.T) {
	auth := loadAuth(t)
	cases := []string{
		"",
		"Bearer",
		"Bearer ",
		"Bearer " + testTokenA + " extra",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")),
		"Basic " + base64.StdEncoding.EncodeToString([]byte("user:")),
		"Basic not-base64!!",
	}
	for _, header := range cases {
		if _, err := auth.AuthenticateBearer(header); !errors.Is(err, model.ErrUnauthenticated) {
			t.Fatalf("bearer %q error = %v, want ErrUnauthenticated", header, err)
		}
	}
	for _, header := range []string{"Bearer " + testTokenA, "Basic", "Basic aGk="} {
		if _, err := auth.AuthenticateProxy(header); !errors.Is(err, model.ErrUnauthenticated) {
			t.Fatalf("proxy %q error = %v, want ErrUnauthenticated", header, err)
		}
	}
}

func TestPermissionSetHas(t *testing.T) {
	set := PermissionRead | PermissionRaw
	if !set.Has(PermissionRead) || !set.Has(PermissionRaw) {
		t.Fatalf("set %s missing declared permissions", set)
	}
	if set.Has(PermissionCapture) {
		t.Fatalf("set %s unexpectedly has capture", set)
	}
	if set.Has(PermissionCapture | PermissionRead) {
		t.Fatal("Has must require every requested permission")
	}
}

func TestAuthenticateProxyAnonymousWhenProxyAuthDisabled(t *testing.T) {
	auth := loadAuth(t)
	auth.SetAnonymousProxy("proj-a")
	cases := map[string]string{
		"": "",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("session-a:")):        "session-a",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("run-1:not-a-token")): "run-1",
		"Bearer whatever": "",
	}
	for header, session := range cases {
		principal, err := auth.AuthenticateProxy(header)
		if err != nil {
			t.Fatalf("proxy %q: %v", header, err)
		}
		if principal.AgentID != "anonymous" || principal.ProjectID != "proj-a" ||
			principal.Permissions != PermissionCapture || principal.Internal || principal.Session != session {
			t.Fatalf("proxy %q principal = %+v", header, principal)
		}
	}
	// A valid token retains its identity even when the proxy is anonymous.
	encoded := base64.StdEncoding.EncodeToString([]byte("s1:" + testTokenB))
	principal, err := auth.AuthenticateProxy("Basic " + encoded)
	if err != nil || principal.AgentID != "agent-b" || principal.Session != "s1" {
		t.Fatalf("valid token = %+v, %v", principal, err)
	}
}

func TestRawForReadersImpliesRawOnlyForReaders(t *testing.T) {
	SetRawForReaders(true)
	t.Cleanup(func() { SetRawForReaders(false) })
	reader := Principal{Permissions: PermissionRead}
	if !reader.Permits(PermissionRaw) || !reader.Permits(PermissionRead|PermissionRaw) {
		t.Fatal("reader must get implicit raw")
	}
	capture := Principal{Permissions: PermissionCapture}
	if capture.Permits(PermissionRaw) {
		t.Fatal("capture-only token must not get raw")
	}
	if reader.Permits(PermissionAdmin) {
		t.Fatal("implicit raw must not grant admin")
	}
}
