package store

import (
	"context"
	"strings"
	"testing"
)

// Regression: schema v3 removes the old passive subsystem tables and
// leaves no support indexes pointing to nonexistent tables.
func TestPassiveTablesDroppedByMigration(t *testing.T) {
	s := openTestStore(t, 64<<20, nil)
	ctx := context.Background()

	var n int
	if err := s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master
		WHERE type = 'table' AND name IN ('passive_job_results', 'passive_job_captures', 'passive_jobs', 'findings')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d passive tables remained", n)
	}
	if v := latestSchemaVersion(); v != 4 {
		t.Fatalf("schema version = %d, expected 4", v)
	}
	for _, stmt := range supportIndexes {
		lower := strings.ToLower(stmt)
		for _, table := range []string{"passive_jobs", "passive_job_captures", "passive_job_results", "findings"} {
			if strings.Contains(lower, table) {
				t.Fatalf("supportIndexes retains an index on %s: %s", table, stmt)
			}
		}
	}
}

// Reopening the volume does not fail due to existing indexes.
func TestSupportIndexesIdempotent(t *testing.T) {
	s := openTestStore(t, 64<<20, nil)
	if err := ensureSupportIndexes(context.Background(), s.db); err != nil {
		t.Fatalf("second ensureSupportIndexes: %v", err)
	}
}
