package context

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// correlationKeyBytes is the size of the per-installation HMAC key for Context
// Pack correlation scopes.
const correlationKeyBytes = 32

// LoadOrCreateCorrelationKey loads the 32-byte HMAC key used for opaque
// correlation scopes, creating it atomically with 0600 permissions (on POSIX)
// when absent. Existing symlinks, non-regular files, broad permissions or
// truncated keys fail closed.
func LoadOrCreateCorrelationKey(path string) ([]byte, error) {
	if key, ok, err := readCorrelationKey(path); ok || err != nil {
		return key, err
	}
	key := make([]byte, correlationKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("packetloom: generate correlation key: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".correlation-key-*")
	if err != nil {
		return nil, fmt.Errorf("packetloom: create correlation key temp: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return nil, fmt.Errorf("packetloom: chmod correlation key temp: %w", err)
	}
	if _, err := tmp.Write(key); err != nil {
		cleanup()
		return nil, fmt.Errorf("packetloom: write correlation key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return nil, fmt.Errorf("packetloom: sync correlation key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return nil, fmt.Errorf("packetloom: close correlation key: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		// On Windows rename fails if another process won the creation race.
		existing, ok, readErr := readCorrelationKey(path)
		_ = os.Remove(tmpName)
		if readErr != nil {
			return nil, readErr
		}
		if ok {
			return existing, nil
		}
		return nil, fmt.Errorf("packetloom: publish correlation key: %w", err)
	}
	if err := syncKeyDir(dir); err != nil {
		return nil, fmt.Errorf("packetloom: sync correlation key directory: %w", err)
	}
	return append([]byte(nil), key...), nil
}

func readCorrelationKey(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path) // #nosec G304 -- correlation key path under data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("packetloom: stat correlation key: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("packetloom: correlation key must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, false, fmt.Errorf("packetloom: correlation key permissions are too broad (want 0600)")
	}
	data, err := os.ReadFile(path) // #nosec G304 -- correlation key path under data directory
	if err != nil {
		return nil, false, fmt.Errorf("packetloom: read correlation key: %w", err)
	}
	if len(data) != correlationKeyBytes {
		return nil, false, fmt.Errorf("packetloom: correlation key must be exactly %d bytes", correlationKeyBytes)
	}
	return append([]byte(nil), data...), true, nil
}
