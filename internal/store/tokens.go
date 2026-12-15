package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/packetloom/packetloom/internal/model"
)

// TokenRecord is the persisted row of a dynamic token. TokenHash is the
// token's hex SHA-256; the plaintext secret is never stored.
type TokenRecord struct {
	ID          string
	TokenHash   string
	AgentID     string
	ProjectID   string
	Permissions []string
	CreatedBy   string
	CreatedAt   time.Time
	ExpiresAt   *time.Time
	RevokedAt   *time.Time
}

// InsertToken persists a dynamic token.
func (s *Store) InsertToken(ctx context.Context, t TokenRecord) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	perms, err := json.Marshal(t.Permissions)
	if err != nil {
		return fmt.Errorf("store: marshal permissions: %w", err)
	}
	var expires any
	if t.ExpiresAt != nil {
		expires = t.ExpiresAt.UTC().UnixNano()
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO api_tokens(id, token_hash, agent_id, project_id,
		permissions, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.TokenHash, t.AgentID, t.ProjectID, string(perms), t.CreatedBy,
		t.CreatedAt.UTC().UnixNano(), expires)
	if err != nil {
		return fmt.Errorf("store: insert token: %w", err)
	}
	return nil
}

// ListTokens returns the project's tokens (including revoked/expired).
func (s *Store) ListTokens(ctx context.Context, projectID string) ([]TokenRecord, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	return s.queryTokens(ctx, `SELECT id, token_hash, agent_id, project_id, permissions, created_by,
		created_at, expires_at, revoked_at FROM api_tokens WHERE project_id = ?
		ORDER BY created_at DESC LIMIT 500`, projectID)
}

// ActiveTokens returns the non-revoked, non-expired tokens from all
// projects, to load the Authenticator at startup.
func (s *Store) ActiveTokens(ctx context.Context) ([]TokenRecord, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	return s.queryTokens(ctx, `SELECT id, token_hash, agent_id, project_id, permissions, created_by,
		created_at, expires_at, revoked_at FROM api_tokens
		WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`, time.Now().UTC().UnixNano())
}

// RevokeToken marks a project token as revoked. ErrNotFound if it does not
// exist in that project.
func (s *Store) RevokeToken(ctx context.Context, projectID, id string) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND project_id = ? AND revoked_at IS NULL`,
		time.Now().UTC().UnixNano(), id, projectID)
	if err != nil {
		return fmt.Errorf("store: revoke token: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists int
		err := s.rdb.QueryRowContext(ctx, "SELECT 1 FROM api_tokens WHERE id = ? AND project_id = ?", id, projectID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return model.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("store: revoke token: %w", err)
		}
		// Already revoked: idempotent.
	}
	return nil
}

func (s *Store) queryTokens(ctx context.Context, query string, args ...any) ([]TokenRecord, error) {
	rows, err := s.rdb.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: read tokens: %w", err)
	}
	defer rows.Close()
	out := []TokenRecord{}
	for rows.Next() {
		var t TokenRecord
		var perms string
		var created int64
		var expires, revoked sql.NullInt64
		if err := rows.Scan(&t.ID, &t.TokenHash, &t.AgentID, &t.ProjectID, &perms, &t.CreatedBy,
			&created, &expires, &revoked); err != nil {
			return nil, fmt.Errorf("store: read tokens: %w", err)
		}
		if err := json.Unmarshal([]byte(perms), &t.Permissions); err != nil {
			return nil, fmt.Errorf("store: decode permissions: %w", err)
		}
		t.CreatedAt = time.Unix(0, created).UTC()
		if expires.Valid {
			v := time.Unix(0, expires.Int64).UTC()
			t.ExpiresAt = &v
		}
		if revoked.Valid {
			v := time.Unix(0, revoked.Int64).UTC()
			t.RevokedAt = &v
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
