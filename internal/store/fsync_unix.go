//go:build !windows

package store

import "os"

// syncDir makes the rename durable in the directory.
func syncDir(dir string) error {
	f, err := os.Open(dir) // #nosec G304 -- dir is a validated internal data directory
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
