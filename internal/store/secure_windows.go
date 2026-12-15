//go:build windows

package store

import "os"

// Windows does not expose a POSIX uid; the volume is local and the target
// product is Linux. Type/symlink are validated, not POSIX ownership.
func checkManagedOwnership(string, os.FileInfo) error { return nil }
