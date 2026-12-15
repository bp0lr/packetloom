//go:build !windows

package context

import "os"

func syncKeyDir(dir string) error {
	f, err := os.Open(dir) // #nosec G304 -- dir is a validated internal key directory
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
