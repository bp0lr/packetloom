package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// createLegacyVolume creates a DB with schema up to upTo and runs seed within
// the same raw connection, simulating a volume prior to the v3 migration.
func createLegacyVolume(t *testing.T, dir string, upTo int, seed func(*sql.DB)) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.ToSlash(filepath.Join(dir, databaseName)))
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatalf("schema_migrations: %v", err)
	}
	for i := range upTo {
		m := migrations[i]
		tx, err := db.Begin()
		if err != nil {
			t.Fatalf("begin %d: %v", m.version, err)
		}
		for _, stmt := range m.stmts {
			if _, err := tx.Exec(stmt); err != nil {
				tx.Rollback()
				t.Fatalf("migration %d stmt: %v", m.version, err)
			}
		}
		if m.goStep != nil {
			if err := m.goStep(context.Background(), tx); err != nil {
				tx.Rollback()
				t.Fatalf("migration %d goStep: %v", m.version, err)
			}
		}
		if _, err := tx.Exec("INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
			m.version, time.Now().UTC().UnixNano()); err != nil {
			tx.Rollback()
			t.Fatalf("registrar %d: %v", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit %d: %v", m.version, err)
		}
	}
	seed(db)
}

func seedLegacyPassiveRows(t *testing.T, db *sql.DB, legacyV2 bool) {
	t.Helper()
	mustExec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.Exec(stmt, args...); err != nil {
			t.Fatalf("seed: %s: %v", stmt, err)
		}
	}
	if legacyV2 {
		mustExec(`ALTER TABLE passive_job_results ADD COLUMN execution_z BLOB`)
		mustExec(`ALTER TABLE findings ADD COLUMN rule_title TEXT NOT NULL DEFAULT ''`)
		mustExec(`ALTER TABLE findings ADD COLUMN kind TEXT NOT NULL DEFAULT 'signal'`)
		mustExec(`CREATE INDEX findings_project_kind ON findings(project_id, kind, commit_seq)`)
	}
	mustExec(`INSERT INTO captures(id, project_id, agent_id, started_at, state, protocol,
		destination, source_name, source_version, request_method, request_url,
		request_protocol, created_at)
		VALUES ('cap_legacy', 'p', 'agent', 1, 'complete', 'http', 'example.test:80',
		'src', '1', 'GET', 'http://example.test/', 'HTTP/1.1', 1)`)
	mustExec(`INSERT INTO passive_jobs(id, project_id, trigger_capture_id, snapshot_id,
		snapshot_seq, selection_reason, state, created_at, updated_at, next_attempt_at)
		VALUES ('job1', 'p', 'cap_legacy', 'snap1', 1, 'latest_complete_http', 'done', 1, 1, 1)`)
	mustExec(`INSERT INTO passive_job_captures(job_id, capture_id) VALUES ('job1', 'cap_legacy')`)
	mustExec(`INSERT INTO passive_job_results(job_id, result_hash, execution, analyzer_version,
		adapter_version, duration_ms, findings_inserted, findings_duplicate, received_at)
		VALUES ('job1', 'h', '{}', 'a', 'b', 1, 0, 0, 1)`)
	mustExec(`INSERT INTO findings(id, project_id, capture_id, capture_seq, rule_id, severity,
		category, title, refs, analyzer_version, adapter_version, fingerprint, snapshot_id,
		job_id, commit_seq, created_at)
		VALUES ('f1', 'p', 'cap_legacy', 1, 'r', 'high', 'c', 't', '[]', 'a', 'b', 'fp1',
		'snap1', 'job1', 1, 1)`)
}

func assertPassiveTablesDropped(t *testing.T, s *Store) {
	t.Helper()
	var n int
	if err := s.rdb.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name IN ('passive_job_results', 'passive_job_captures', 'passive_jobs', 'findings')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d passive tables remained after v3 migration", n)
	}
	if err := s.rdb.QueryRow("SELECT MAX(version) FROM schema_migrations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != latestSchemaVersion() {
		t.Fatalf("schema_migrations max = %d, want %d", n, latestSchemaVersion())
	}
	if err := s.rdb.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name IN ('actions', 'action_variants', 'action_audit')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("missing action tables: %d/3", n)
	}
	if err := s.rdb.QueryRow("SELECT COUNT(*) FROM captures WHERE id = 'cap_legacy'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("preserved captures = %d, want 1", n)
	}
	if err := s.rdb.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name IN ('api_tokens', 'capture_fts')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("missing non-passive tables: %d/2", n)
	}
}

func TestMigrationV3FromLegacyVersions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		upTo     int
		legacyV2 bool
	}{
		{"v1_to_v3", 1, false},
		{"v2_to_v3", 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			createLegacyVolume(t, dir, tc.upTo, func(db *sql.DB) {
				seedLegacyPassiveRows(t, db, tc.legacyV2)
			})
			s, err := Open(context.Background(), Options{
				DataDir:           dir,
				ReaderLimit:       1,
				QuotaBytes:        8 << 20,
				StateReserveBytes: 64 << 10,
			})
			if err != nil {
				t.Fatalf("Open legacy %s: %v", tc.name, err)
			}
			defer s.Close()
			assertPassiveTablesDropped(t, s)
		})
	}
}
