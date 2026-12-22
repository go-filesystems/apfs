//go:build !windows

package filesystem_apfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// statDev returns the device number of the file system holding p; replaceable
// by tests.
var statDev = func(p string) (uint64, error) {
	fi, err := os.Stat(p)
	if err != nil {
		return 0, err
	}
	return devOf(fi)
}

// devOf reads st_dev from fi, and fails when the platform gives none.
func devOf(fi os.FileInfo) (uint64, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no st_dev")
	}
	return uint64(st.Dev), nil
}

// pathIsMountpoint reports whether dir is the root of a mounted file system:
// its st_dev differs from its parent's. A path that does not exist has
// nothing to remove. A dir or parent whose device cannot be read is reported
// as mounted, so the caller never removes what it could not verify.
func pathIsMountpoint(dir string) bool {
	dev, err := statDev(dir)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	parent, err := statDev(filepath.Dir(filepath.Clean(dir)))
	if err != nil {
		return true
	}
	return dev != parent
}
