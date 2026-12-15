package agentops

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/packetloom/packetloom/internal/config"
	"github.com/packetloom/packetloom/internal/model"
	"github.com/packetloom/packetloom/internal/store"
)

const (
	defaultTokenTTL = 24 * time.Hour
	maxTokenTTL     = 30 * 24 * time.Hour
)

// TokenAdmin issues, lists, and revokes dynamic tokens without restarting. Tokens
// are stored hashed in the store and registered in the Authenticator
// shared by proxy, API, and MCP.
type TokenAdmin struct {
	Store *store.Store
	Auth  *config.Authenticator
	// Logger records persisted tokens that could not be loaded. Nil uses
	// slog.Default().
	Logger *slog.Logger
}

// reservedAgentIDs cannot be assigned to a dynamic token: Packetloom uses
// them internally (the replay principal).
var reservedAgentIDs = []string{"packetloom", "packetloom-replay", "owner", "anonymous", "panel"}

// Load registers persisted active tokens in the Authenticator. It returns
// how many were loaded; invalid records are discarded with a warning.
func (t *TokenAdmin) Load(ctx context.Context) (int, error) {
	records, err := t.Store.ActiveTokens(ctx)
	if err != nil {
		return 0, err
	}
	logger := t.Logger
	if logger == nil {
		logger = slog.Default()
	}
	loaded := 0
	for _, r := range records {
		reserved := false
		for _, id := range reservedAgentIDs {
			if strings.EqualFold(r.AgentID, id) {
				reserved = true
				break
			}
		}
		if reserved {
			logger.WarnContext(ctx, "dynamic token skipped: agent_id is reserved",
				"token_id", r.ID, "project_id", r.ProjectID)
			continue
		}
		dt, err := toDynamic(r)
		if err != nil {
			logger.WarnContext(ctx, "dynamic token skipped: invalid persisted record",
				"token_id", r.ID, "project_id", r.ProjectID, "err", err)
			continue
		}
		t.Auth.PutDynamic(dt)
		loaded++
	}
	return loaded, nil
}

// Issue issues a token for the admin's project. An admin cannot issue
// admin or permissions it lacks (there is no escalation).
func (t *TokenAdmin) Issue(ctx context.Context, admin config.Principal, req model.TokenRequest) (model.IssuedToken, error) {
	if !admin.Permits(config.PermissionAdmin) {
		return model.IssuedToken{}, model.ErrPermissionDenied
	}
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" || len(agentID) > 128 || !safeIdent(agentID) {
		return model.IssuedToken{}, fmt.Errorf("%w: agent_id must match [A-Za-z0-9._-]{1,128}", model.ErrInvalidArgument)
	}
	// A dynamic token cannot impersonate a static identity or the
	// internal principal: its captures would be attributed to another agent.
	for _, reserved := range reservedAgentIDs {
		if strings.EqualFold(agentID, reserved) {
			return model.IssuedToken{}, fmt.Errorf("%w: agent_id %q is reserved", model.ErrInvalidArgument, agentID)
		}
	}
	if t.Auth != nil && t.Auth.HasStaticAgent(agentID) {
		return model.IssuedToken{}, fmt.Errorf("%w: agent_id %q belongs to a configured identity", model.ErrInvalidArgument, agentID)
	}
	perms, err := config.ParsePermissions(req.Permissions)
	if err != nil || perms == 0 {
		return model.IssuedToken{}, fmt.Errorf("%w: invalid permissions", model.ErrInvalidArgument)
	}
	if perms.Has(config.PermissionAdmin) {
		return model.IssuedToken{}, fmt.Errorf("%w: a dynamic token cannot carry admin", model.ErrInvalidArgument)
	}
	if perms.Has(config.PermissionRaw) && !perms.Has(config.PermissionRead) {
		return model.IssuedToken{}, fmt.Errorf("%w: raw requires read", model.ErrInvalidArgument)
	}
	if perms.Has(config.PermissionActive) && !perms.Has(config.PermissionRead) {
		return model.IssuedToken{}, fmt.Errorf("%w: active requires read", model.ErrInvalidArgument)
	}
	// No escalation: an admin only delegates permissions it has itself (an
	// admin without raw/active cannot mint a token with raw/active).
	if missing := perms &^ admin.Permissions; missing != 0 {
		return model.IssuedToken{}, fmt.Errorf("%w: cannot grant permissions the issuing credential lacks (%s)", model.ErrInvalidArgument, missing.String())
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = defaultTokenTTL
	}
	if ttl > maxTokenTTL {
		ttl = maxTokenTTL
	}
	token, err := config.NewRandomToken()
	if err != nil {
		return model.IssuedToken{}, err
	}
	digest := config.TokenDigest(token)
	if t.Auth.StaticDigestInUse(digest) {
		return model.IssuedToken{}, fmt.Errorf("token collision")
	}
	idRaw, err := config.NewRandomToken()
	if err != nil {
		return model.IssuedToken{}, err
	}
	now := time.Now().UTC()
	expires := now.Add(ttl)
	rec := store.TokenRecord{
		ID:          "tok_" + idRaw[:24],
		TokenHash:   hex.EncodeToString(digest[:]),
		AgentID:     agentID,
		ProjectID:   admin.ProjectID,
		Permissions: perms.Names(),
		CreatedBy:   admin.AgentID,
		CreatedAt:   now,
		ExpiresAt:   &expires,
	}
	if err := t.Store.InsertToken(ctx, rec); err != nil {
		return model.IssuedToken{}, err
	}
	t.Auth.PutDynamic(config.DynamicToken{
		ID: rec.ID, Digest: digest, AgentID: agentID, ProjectID: admin.ProjectID,
		Permissions: perms, ExpiresAt: expires,
	})
	return model.IssuedToken{TokenInfo: info(rec), Token: token}, nil
}

// List returns the admin's project tokens.
func (t *TokenAdmin) List(ctx context.Context, admin config.Principal) ([]model.TokenInfo, error) {
	if !admin.Permits(config.PermissionAdmin) {
		return nil, model.ErrPermissionDenied
	}
	records, err := t.Store.ListTokens(ctx, admin.ProjectID)
	if err != nil {
		return nil, err
	}
	out := make([]model.TokenInfo, 0, len(records))
	for _, r := range records {
		out = append(out, info(r))
	}
	return out, nil
}

// Revoke revokes a token from the admin's project: it stops authenticating
// immediately and its open proxy connections are closed.
func (t *TokenAdmin) Revoke(ctx context.Context, admin config.Principal, id string) error {
	if !admin.Permits(config.PermissionAdmin) {
		return model.ErrPermissionDenied
	}
	if !strings.HasPrefix(id, "tok_") || len(id) > 64 {
		return model.ErrNotFound
	}
	if err := t.Store.RevokeToken(ctx, admin.ProjectID, id); err != nil {
		return err
	}
	t.Auth.RemoveDynamic(id)
	return nil
}

func toDynamic(r store.TokenRecord) (config.DynamicToken, error) {
	raw, err := hex.DecodeString(r.TokenHash)
	if err != nil || len(raw) != 32 {
		return config.DynamicToken{}, fmt.Errorf("invalid hash")
	}
	perms, err := config.ParsePermissions(r.Permissions)
	if err != nil {
		return config.DynamicToken{}, err
	}
	if perms == 0 || perms.Has(config.PermissionAdmin) ||
		(perms.Has(config.PermissionRaw) && !perms.Has(config.PermissionRead)) ||
		(perms.Has(config.PermissionActive) && !perms.Has(config.PermissionRead)) {
		return config.DynamicToken{}, fmt.Errorf("invalid persisted permissions")
	}
	var digest [32]byte
	copy(digest[:], raw)
	dt := config.DynamicToken{ID: r.ID, Digest: digest, AgentID: r.AgentID, ProjectID: r.ProjectID, Permissions: perms}
	if r.ExpiresAt != nil {
		dt.ExpiresAt = *r.ExpiresAt
	}
	return dt, nil
}

func info(r store.TokenRecord) model.TokenInfo {
	return model.TokenInfo{
		ID: r.ID, AgentID: r.AgentID, Permissions: r.Permissions, CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, RevokedAt: r.RevokedAt,
	}
}

func safeIdent(v string) bool {
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}
