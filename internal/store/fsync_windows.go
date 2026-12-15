//go:build windows

package store

// syncDir has no portable equivalent of directory fsync on Windows.
// The NTFS rename is confirmed by closing/FlushFileBuffers of the file; the
// target product is Linux and this difference is documented. No nonexistent
// guarantee is simulated.
func syncDir(string) error { return nil }
