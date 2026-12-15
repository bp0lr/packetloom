package agentops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), store.Options{
		DataDir:           t.TempDir(),
		ReaderLimit:       2,
		QuotaBytes:        64 << 20,
		StateReserveBytes: 256 << 10,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// Regression: a dynamic token cannot use the reserved agent_id of the
// internal replay principal.
func TestIssueTokenRejectsReservedAgentID(t *testing.T) {
	ta := &TokenAdmin{Auth: &config.Authenticator{}}
	admin := config.Principal{ProjectID: "p", AgentID: "root", Permissions: config.PermissionAdmin | config.PermissionRead}
	for _, id := range []string{"packetloom-replay", "PacketLoom-Replay", "packetloom", "anonymous", "panel", "owner"} {
		_, err := ta.Issue(context.Background(), admin, model.TokenRequest{AgentID: id, Permissions: []string{"read"}})
		if !errors.Is(err, model.ErrInvalidArgument) || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("agent_id %q: err = %v, want reserved", id, err)
		}
	}
}

// Regression: Load counts only loaded tokens and discards (with a warning)
// invalid records.
func TestLoadCountsOnlyValidTokens(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	expires := time.Now().Add(time.Hour).UTC()
	auth := &config.Authenticator{}
	ta := &TokenAdmin{Store: st, Auth: auth, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	admin := config.Principal{ProjectID: "proj", AgentID: "root", Permissions: config.PermissionAdmin | config.PermissionRead}
	issued, err := ta.Issue(ctx, admin, model.TokenRequest{AgentID: "worker-1", Permissions: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InsertToken(ctx, store.TokenRecord{
		ID: "tok_broken", TokenHash: "not-hex", AgentID: "x", ProjectID: "proj",
		Permissions: []string{"read"}, CreatedBy: "root", CreatedAt: time.Now().UTC(), ExpiresAt: &expires,
	}); err != nil {
		t.Fatal(err)
	}
	reservedHash := config.TokenDigest("reserved-persisted-token")
	if err := st.InsertToken(ctx, store.TokenRecord{
		ID: "tok_reserved", TokenHash: fmt.Sprintf("%x", reservedHash[:]), AgentID: "anonymous", ProjectID: "proj",
		Permissions: []string{"read"}, CreatedBy: "root", CreatedAt: time.Now().UTC(), ExpiresAt: &expires,
	}); err != nil {
		t.Fatal(err)
	}
	adminHash := config.TokenDigest("admin-persisted-token")
	if err := st.InsertToken(ctx, store.TokenRecord{
		ID: "tok_admin", TokenHash: fmt.Sprintf("%x", adminHash[:]), AgentID: "persisted-admin", ProjectID: "proj",
		Permissions: []string{"read", "admin"}, CreatedBy: "root", CreatedAt: time.Now().UTC(), ExpiresAt: &expires,
	}); err != nil {
		t.Fatal(err)
	}
	fresh := &config.Authenticator{}
	n, err := (&TokenAdmin{Store: st, Auth: fresh, Logger: ta.Logger}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("loaded = %d, want 1 (the broken record must not count)", n)
	}
	p, err := fresh.AuthenticateBearer("Bearer " + issued.Token)
	if err != nil || p.AgentID != "worker-1" {
		t.Fatalf("loaded token does not authenticate: %+v %v", p, err)
	}
}
