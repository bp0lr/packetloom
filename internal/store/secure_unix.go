//go:build !windows

package store

import (
	"fmt"
	"os"
	"syscall"
)

// checkManagedOwnership requires the path to belong to the effective user.
// An adversary with the same UID can already alter the DB and blobs; this
// check prevents accepting trees restored by another owner.
func checkManagedOwnership(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("store: ownership not verifiable on %s", path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("store: %s belongs to uid %d, not to effective uid %d", path, st.Uid, os.Geteuid())
	}
	return nil
}
