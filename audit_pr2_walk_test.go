package filesystem_apfs

import (
	"os"
	"path/filepath"
	"testing"
)

// The parent walk must end quietly at the root and on a missing inode, and
// must find a directory among its own ancestors.
func TestRefuseMoveIntoSelfWalk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "Walk"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	noPanic(t, "missing inode", func() {
		if err := v.refuseMoveIntoSelf(9999, 8888); err != nil {
			t.Errorf("walk over a missing inode: %v", err)
		}
	})
	noPanic(t, "root", func() {
		if err := v.refuseMoveIntoSelf(9999, apfsRootDirInoNum); err != nil {
			t.Errorf("walk ending at the root: %v", err)
		}
	})
	noPanic(t, "self", func() {
		if err := v.refuseMoveIntoSelf(9999, 9999); err == nil {
			t.Error("directory into itself accepted")
		}
	})
}
