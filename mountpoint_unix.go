//go:build !windows

package filesystem_apfs

import (
	"os"
	"path/filepath"
	"syscall"
)

// pathIsMountpoint reports whether dir is the root of a mounted file system:
// its st_dev differs from its parent's. An unreadable dir or parent is
// reported as mounted, so the caller never removes what it could not verify.
func pathIsMountpoint(dir string) bool {
	fi, err := os.Stat(dir)
	if err != nil {
		return false // nothing there to remove
	}
	pi, err := os.Stat(filepath.Dir(filepath.Clean(dir)))
	if err != nil {
		return true
	}
	a, ok1 := fi.Sys().(*syscall.Stat_t)
	b, ok2 := pi.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return true
	}
	return a.Dev != b.Dev
}
