package context

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestLoadOrCreateCorrelationKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "correlation.hmac.key")
	first, err := LoadOrCreateCorrelationKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != correlationKeyBytes {
		t.Fatalf("key len = %d", len(first))
	}
	second, err := LoadOrCreateCorrelationKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("key was regenerated")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("key permissions too broad: %v", info.Mode().Perm())
	}
	if err := os.WriteFile(path, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCorrelationKey(path); err == nil {
		t.Fatal("short key file must fail closed")
	}
}
