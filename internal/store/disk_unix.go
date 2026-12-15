//go:build !windows

package store

import "syscall"

// freeDiskBytes reports the bytes available to the user on the volume.
func freeDiskBytes(path string) (int64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, false
	}
	if st.Bsize <= 0 {
		return 0, false
	}
	bsize := uint64(st.Bsize) // #nosec G115 -- block size is validated positive above
	const maxInt64 = uint64(1<<63 - 1)
	if st.Bavail > maxInt64/bsize {
		return int64(maxInt64), true
	}
	return int64(st.Bavail * bsize), true // #nosec G115 -- bounded to maxInt64 above
}
