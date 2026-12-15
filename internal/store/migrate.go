package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	stmts   []string
	// goStep runs inside the same transaction, after stmts, for
	// rewrites that cannot be expressed in SQL.
	goStep func(ctx context.Context, tx *sql.Tx) error
	// compacts indicates the migration frees space and VACUUM is appropriate.
	compacts bool
}

// migrations is the single source of truth for the schema. Each version is applied
// in a transaction and recorded in schema_migrations; an older binary
// than the schema refuses to start instead of operating blindly.
var migrations = []migration{
	{
		version: 1,
		stmts: []string{
			`CREATE TABLE store_meta (
				name TEXT PRIMARY KEY,
				int_value INTEGER NOT NULL
			) WITHOUT ROWID`,
			`INSERT INTO store_meta(name, int_value) VALUES ('commit_seq', 0)`,
			`CREATE TABLE project_state (
				project_id TEXT PRIMARY KEY,
				retention_epoch INTEGER NOT NULL DEFAULT 0
			) WITHOUT ROWID`,
			`CREATE TABLE blobs (
				project_id TEXT NOT NULL,
				hash TEXT NOT NULL,
				stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
				ref_count INTEGER NOT NULL DEFAULT 0 CHECK (ref_count >= 0),
				created_at INTEGER NOT NULL,
				PRIMARY KEY (project_id, hash)
			) WITHOUT ROWID`,
			`CREATE TABLE captures (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL UNIQUE,
				project_id TEXT NOT NULL,
				agent_id TEXT NOT NULL,
				identity_value TEXT,
				identity_source TEXT,
				started_at INTEGER NOT NULL,
				completed_at INTEGER,
				state TEXT NOT NULL,
				protocol TEXT NOT NULL,
				destination TEXT NOT NULL,
				source_name TEXT NOT NULL,
				source_version TEXT NOT NULL,
				request_method TEXT NOT NULL,
				request_url TEXT NOT NULL,
				request_protocol TEXT NOT NULL,
				request_headers_complete INTEGER NOT NULL DEFAULT 0,
				request_body TEXT,
				response_status INTEGER,
				response_protocol TEXT,
				response_headers_complete INTEGER NOT NULL DEFAULT 0,
				response_body TEXT,
				has_response INTEGER NOT NULL DEFAULT 0,
				host TEXT,
				error_kind TEXT,
				error_message TEXT,
				commit_seq INTEGER,
				created_at INTEGER NOT NULL
			)`,
			`CREATE INDEX captures_project_seq ON captures(project_id, seq DESC)`,
			`CREATE INDEX captures_project_started ON captures(project_id, started_at DESC, seq DESC)`,
			`CREATE INDEX captures_project_host ON captures(project_id, host, seq DESC)`,
			`CREATE INDEX captures_project_method ON captures(project_id, request_method, seq DESC)`,
			`CREATE INDEX captures_project_status ON captures(project_id, response_status, seq DESC)`,
			`CREATE INDEX captures_project_agent ON captures(project_id, agent_id, seq DESC)`,
			`CREATE INDEX captures_project_commit ON captures(project_id, commit_seq, seq DESC)`,
			`CREATE TABLE capture_versions (
				capture_id TEXT NOT NULL,
				version_seq INTEGER NOT NULL,
				seq INTEGER NOT NULL,
				project_id TEXT NOT NULL,
				agent_id TEXT NOT NULL,
				identity_value TEXT,
				identity_source TEXT,
				started_at INTEGER NOT NULL,
				completed_at INTEGER,
				state TEXT NOT NULL,
				protocol TEXT NOT NULL,
				destination TEXT NOT NULL,
				source_name TEXT NOT NULL,
				source_version TEXT NOT NULL,
				request_method TEXT NOT NULL,
				request_url TEXT NOT NULL,
				request_protocol TEXT NOT NULL,
				request_headers_complete INTEGER NOT NULL,
				request_headers TEXT NOT NULL,
				request_body TEXT,
				response_status INTEGER,
				response_protocol TEXT,
				response_headers_complete INTEGER NOT NULL,
				response_headers TEXT NOT NULL,
				response_body TEXT,
				has_response INTEGER NOT NULL,
				host TEXT,
				error_kind TEXT,
				error_message TEXT,
				created_at INTEGER NOT NULL,
				PRIMARY KEY (capture_id, version_seq),
				FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
			) WITHOUT ROWID`,
			`CREATE INDEX capture_versions_project ON capture_versions(project_id, version_seq)`,
			`CREATE INDEX capture_versions_capture ON capture_versions(capture_id, version_seq DESC)`,
			`CREATE INDEX capture_versions_project_seq ON capture_versions(project_id, seq DESC)`,
			`CREATE TABLE capture_headers (
				capture_id TEXT NOT NULL,
				side TEXT NOT NULL CHECK (side IN ('request', 'response')),
				ordinal INTEGER NOT NULL,
				name TEXT NOT NULL,
				value TEXT NOT NULL,
				PRIMARY KEY (capture_id, side, ordinal),
				FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
			) WITHOUT ROWID`,
			`CREATE TABLE websocket_messages (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL UNIQUE,
				capture_id TEXT NOT NULL,
				project_id TEXT NOT NULL,
				message_sequence INTEGER NOT NULL,
				direction TEXT NOT NULL,
				opcode TEXT NOT NULL,
				observed_at INTEGER NOT NULL,
				body_hash TEXT NOT NULL,
				body_stored_bytes INTEGER NOT NULL CHECK (body_stored_bytes >= 0),
				body_observed_bytes INTEGER NOT NULL CHECK (body_observed_bytes >= 0),
				body_truncated INTEGER NOT NULL,
				body_reason TEXT,
				body_content_type TEXT,
				body_content_encoding TEXT,
				state TEXT NOT NULL,
				commit_seq INTEGER NOT NULL,
				UNIQUE (capture_id, message_sequence),
				FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
			)`,
			`CREATE INDEX websocket_project_capture_seq ON websocket_messages(project_id, capture_id, message_sequence)`,
			`CREATE INDEX websocket_project_commit ON websocket_messages(project_id, commit_seq)`,
			`CREATE TABLE findings (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL,
				project_id TEXT NOT NULL,
				capture_id TEXT NOT NULL,
				capture_seq INTEGER NOT NULL,
				rule_id TEXT NOT NULL,
				severity TEXT NOT NULL,
				category TEXT NOT NULL,
				title TEXT NOT NULL,
				evidence BLOB,
				refs TEXT NOT NULL,
				analyzer_version TEXT NOT NULL,
				adapter_version TEXT NOT NULL,
				fingerprint TEXT NOT NULL,
				snapshot_id TEXT NOT NULL,
				job_id TEXT NOT NULL,
				commit_seq INTEGER NOT NULL,
				created_at INTEGER NOT NULL,
				UNIQUE (project_id, fingerprint),
				FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
			)`,
			`CREATE INDEX findings_project_order ON findings(project_id, capture_seq, rule_id, fingerprint)`,
			`CREATE INDEX findings_project_commit ON findings(project_id, commit_seq, seq)`,
			`CREATE INDEX findings_project_capture ON findings(project_id, capture_id)`,
			`CREATE TABLE passive_jobs (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL UNIQUE,
				project_id TEXT NOT NULL,
				trigger_capture_id TEXT NOT NULL,
				snapshot_id TEXT NOT NULL,
				snapshot_seq INTEGER NOT NULL,
				selection_reason TEXT NOT NULL,
				snapshot_complete INTEGER NOT NULL DEFAULT 0,
				snapshot_input_completeness TEXT NOT NULL DEFAULT '',
				retention_epoch INTEGER NOT NULL DEFAULT 0,
				state TEXT NOT NULL CHECK (state IN ('pending', 'leased', 'done', 'failed')),
				attempts INTEGER NOT NULL DEFAULT 0,
				lease_token_hash TEXT,
				lease_expires_at INTEGER,
				completed_lease_token_hash TEXT,
				last_error_kind TEXT,
				last_error_message TEXT,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				next_attempt_at INTEGER NOT NULL,
				completed_at INTEGER,
				UNIQUE (trigger_capture_id),
				FOREIGN KEY (trigger_capture_id) REFERENCES captures(id) ON DELETE CASCADE
			)`,
			`CREATE INDEX passive_jobs_lease ON passive_jobs(state, next_attempt_at, seq)`,
			`CREATE INDEX passive_jobs_project ON passive_jobs(project_id, state)`,
			`CREATE TABLE passive_job_captures (
				job_id TEXT NOT NULL,
				capture_id TEXT NOT NULL,
				PRIMARY KEY (job_id, capture_id),
				FOREIGN KEY (job_id) REFERENCES passive_jobs(id) ON DELETE CASCADE
			) WITHOUT ROWID`,
			`CREATE TABLE passive_job_results (
				job_id TEXT PRIMARY KEY,
				result_hash TEXT NOT NULL,
				execution TEXT NOT NULL,
				analyzer_version TEXT NOT NULL,
				adapter_version TEXT NOT NULL,
				duration_ms INTEGER NOT NULL,
				findings_inserted INTEGER NOT NULL,
				findings_duplicate INTEGER NOT NULL,
				received_at INTEGER NOT NULL,
				FOREIGN KEY (job_id) REFERENCES passive_jobs(id) ON DELETE CASCADE
			) WITHOUT ROWID`,
		},
	},
	{
		// v2: speed and ergonomics for agents (sessions, replay, search,
		// dynamic tokens) and corpus compaction.
		version: 2,
		stmts: []string{
			`ALTER TABLE captures ADD COLUMN session TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE captures ADD COLUMN replay_of TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE capture_versions ADD COLUMN session TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE capture_versions ADD COLUMN replay_of TEXT NOT NULL DEFAULT ''`,
			`CREATE INDEX captures_project_session ON captures(project_id, session, seq DESC)`,
			`CREATE INDEX captures_project_replay ON captures(project_id, replay_of) WHERE replay_of != ''`,
			`CREATE INDEX captures_commit ON captures(commit_seq)`,
			// Indexes the read path no longer uses and that made each
			// writer insert/update more expensive (including the PK duplicate).
			`DROP INDEX captures_project_method`,
			`DROP INDEX captures_project_agent`,
			`DROP INDEX captures_project_status`,
			`DROP INDEX captures_project_commit`,
			`DROP INDEX capture_versions_project`,
			`DROP INDEX capture_versions_capture`,
			`DROP INDEX capture_versions_project_seq`,
			`CREATE TABLE api_tokens (
				id TEXT PRIMARY KEY,
				token_hash TEXT NOT NULL UNIQUE,
				agent_id TEXT NOT NULL,
				project_id TEXT NOT NULL,
				permissions TEXT NOT NULL,
				created_by TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				expires_at INTEGER,
				revoked_at INTEGER
			) WITHOUT ROWID`,
			`CREATE INDEX api_tokens_project ON api_tokens(project_id, created_at)`,
			`CREATE VIRTUAL TABLE capture_fts USING fts5(
				url, req_headers, req_body, resp_headers, resp_body,
				content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2'
			)`,
			`CREATE TABLE capture_fts_map (
				rowid INTEGER PRIMARY KEY,
				capture_id TEXT NOT NULL UNIQUE,
				project_id TEXT NOT NULL,
				FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
			)`,
			// Retention deletes captures; the cascade deletes the map and this
			// trigger deletes the FTS row (contentless_delete=1).
			`CREATE TRIGGER capture_fts_map_delete AFTER DELETE ON capture_fts_map BEGIN
				DELETE FROM capture_fts WHERE rowid = old.rowid;
			END`,
			`INSERT INTO store_meta(name, int_value) VALUES ('fts_cursor', 0)`,
		},
		goStep:   purgeTerminalCaptureVersionsV2,
		compacts: true,
	},
	{
		// v3: removes the old passive subsystem tables. Children before
		// parents to respect foreign keys.
		version: 3,
		stmts: []string{
			`DROP TABLE IF EXISTS passive_job_results`,
			`DROP TABLE IF EXISTS passive_job_captures`,
			`DROP TABLE IF EXISTS passive_jobs`,
			`DROP TABLE IF EXISTS findings`,
		},
		compacts: true,
	},
	{
		// v4: idempotent replay/probe action journal in the same store.
		version: 4,
		stmts: []string{
			`CREATE TABLE actions (
				id TEXT PRIMARY KEY,
				project_id TEXT NOT NULL,
				action TEXT NOT NULL CHECK (action IN ('replay', 'probe')),
				operation_id TEXT NOT NULL,
				command_sha256 TEXT NOT NULL,
				agent_id TEXT NOT NULL,
				session TEXT NOT NULL DEFAULT '',
				state TEXT NOT NULL CHECK (state IN ('reserved', 'dispatching', 'terminal', 'unresolved', 'abandoned', 'expired')),
				possibly_sent INTEGER NOT NULL DEFAULT 0 CHECK (possibly_sent IN (0, 1)),
				snapshot_seq INTEGER NOT NULL DEFAULT 0,
				capture_id TEXT NOT NULL DEFAULT '',
				error_class TEXT NOT NULL DEFAULT '',
				outcome_json TEXT NOT NULL DEFAULT '',
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL,
				completed_at INTEGER,
				UNIQUE (project_id, action, operation_id)
			)`,
			`CREATE INDEX actions_project_state ON actions(project_id, state)`,
			`CREATE TABLE action_variants (
				action_id TEXT NOT NULL,
				variant_index INTEGER NOT NULL,
				variant_sha256 TEXT NOT NULL,
				state TEXT NOT NULL CHECK (state IN ('reserved', 'dispatching', 'terminal', 'unresolved', 'abandoned', 'expired')),
				possibly_sent INTEGER NOT NULL DEFAULT 0 CHECK (possibly_sent IN (0, 1)),
				capture_id TEXT NOT NULL DEFAULT '',
				error_class TEXT NOT NULL DEFAULT '',
				outcome_json TEXT NOT NULL DEFAULT '',
				updated_at INTEGER NOT NULL,
				PRIMARY KEY (action_id, variant_index),
				FOREIGN KEY (action_id) REFERENCES actions(id) ON DELETE CASCADE
			) WITHOUT ROWID`,
			`CREATE TABLE action_audit (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				action_id TEXT NOT NULL,
				at INTEGER NOT NULL,
				actor TEXT NOT NULL,
				event TEXT NOT NULL,
				reason TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX action_audit_action ON action_audit(action_id, seq)`,
			`ALTER TABLE captures ADD COLUMN action_operation_id TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE captures ADD COLUMN action_kind TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE captures ADD COLUMN action_variant_index INTEGER NOT NULL DEFAULT 0`,
			`CREATE INDEX captures_action_op ON captures(project_id, action_operation_id) WHERE action_operation_id != ''`,
			`ALTER TABLE capture_versions ADD COLUMN action_operation_id TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE capture_versions ADD COLUMN action_kind TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE capture_versions ADD COLUMN action_variant_index INTEGER NOT NULL DEFAULT 0`,
		},
	},
}

func latestSchemaVersion() int {
	if len(migrations) == 0 {
		return 0
	}
	return migrations[len(migrations)-1].version
}

// migrate applies pending migrations. Returns compacted=true if any
// freed space and VACUUM is appropriate (outside a transaction, see vacuumIfRoom).
func migrate(ctx context.Context, db *sql.DB) (compacted bool, err error) {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return false, fmt.Errorf("store: create schema_migrations: %w", err)
	}

	applied := map[int]bool{}
	rows, err := db.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	if err != nil {
		return false, fmt.Errorf("store: read migrations: %w", err)
	}
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return false, fmt.Errorf("store: read migrations: %w", err)
		}
		applied[v] = true
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("store: read migrations: %w", err)
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("store: read migrations: %w", err)
	}

	known := map[int]bool{}
	for _, m := range migrations {
		known[m.version] = true
	}
	for v := range applied {
		if !known[v] {
			return false, fmt.Errorf("store: unknown schema %d; the binary is older than the volume", v)
		}
	}

	for _, m := range migrations {
		if applied[m.version] {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return false, fmt.Errorf("store: begin migration %d: %w", m.version, err)
		}
		for i, stmt := range m.stmts {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				_ = tx.Rollback()
				return false, fmt.Errorf("store: migration %d (statement %d): %w", m.version, i+1, err)
			}
		}
		if m.goStep != nil {
			if err := m.goStep(ctx, tx); err != nil {
				_ = tx.Rollback()
				return false, fmt.Errorf("store: migration %d (Go step): %w", m.version, err)
			}
		}
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
			m.version, time.Now().UTC().UnixNano()); err != nil {
			_ = tx.Rollback()
			return false, fmt.Errorf("store: record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("store: commit migration %d: %w", m.version, err)
		}
		if m.compacts {
			compacted = true
		}
	}
	return compacted, nil
}

// supportIndexes are purely performance indexes that do not change the
// logical schema: they are created idempotently on every Open, without a
// migration version, so an older binary can keep opening the volume
// (rollback) and simply ignore them.
var supportIndexes = []string{
	`CREATE INDEX IF NOT EXISTS actions_capture ON actions(project_id, capture_id) WHERE capture_id != ''`,
	`CREATE INDEX IF NOT EXISTS action_variants_capture ON action_variants(capture_id) WHERE capture_id != ''`,
}

func ensureSupportIndexes(ctx context.Context, db *sql.DB) error {
	for _, stmt := range supportIndexes {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("store: create support index: %w", err)
		}
	}
	return nil
}

func loadBlobUsage(ctx context.Context, db *sql.DB) (int64, error) {
	var used sql.NullInt64
	if err := db.QueryRowContext(ctx, "SELECT SUM(stored_bytes) FROM blobs").Scan(&used); err != nil {
		return 0, fmt.Errorf("store: compute blob usage: %w", err)
	}
	if !used.Valid {
		return 0, nil
	}
	return used.Int64, nil
}
