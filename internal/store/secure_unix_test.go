//go:build !windows

package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPreexistingSymlinkIsRejected(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatalf("Mkdir data: %v", err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("Mkdir outside: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dataDir, "blobs")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	opts := Options{DataDir: dataDir, ReaderLimit: 1, QuotaBytes: 8 << 20, StateReserveBytes: 64 << 10}
	if _, err := Open(ctx, opts); err == nil {
		t.Fatalf("Open accepted blobs as a symlink")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatalf("ReadDir outside: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("write outside DataDir: %v", entries)
	}
}

func TestManagedProjectSymlinkIsRejected(t *testing.T) {
	ctx := context.Background()
	s := openTestStore(t, 8<<20, nil)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatalf("Mkdir outside: %v", err)
	}
	projectDir := s.blobs.projectDir("proj-symlink")
	if err := os.Symlink(outside, projectDir); err != nil {
		t.Fatalf("Symlink project: %v", err)
	}
	if _, err := s.NewBodyWriter(ctx, "proj-symlink", 1024); err == nil {
		t.Fatalf("NewBodyWriter accepted project dir symlink")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatalf("ReadDir outside: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("write outside blobs: %v", entries)
	}
}
