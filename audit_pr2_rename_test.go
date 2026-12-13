package filesystem_apfs

import (
	"path/filepath"
	"testing"
)

// A directory must not be renamed into itself or its own subtree, and must
// not replace a regular file (review of PR #67).
func TestRenameDirectoryRefusals(t *testing.T) {
	fs, err := Format(filepath.Join(t.TempDir(), "rn.apfs"), 8<<20, FormatConfig{Label: "RN"})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	defer fs.Close()
	for _, d := range []string{"/a", "/a/b", "/a/b/c"} {
		if err := fs.MkDir(d, 0o755); err != nil {
			t.Fatalf("MkDir %s: %v", d, err)
		}
	}
	if err := fs.WriteFile("/file", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{"/a/x", "/a/b/x", "/a/b/c/x"} {
		noPanic(t, "rename "+dst, func() {
			if err := fs.Rename("/a", dst); err == nil {
				t.Errorf("Rename(/a, %s) into own subtree succeeded", dst)
			}
		})
	}
	if _, err := fs.Stat("/a/b/c"); err != nil {
		t.Fatalf("subtree lost after refused renames: %v", err)
	}
	noPanic(t, "dir over file", func() {
		if err := fs.Rename("/a", "/file"); err == nil {
			t.Error("directory replaced a regular file")
		}
	})
	if _, err := fs.Stat("/file"); err != nil {
		t.Fatalf("file lost after refused rename: %v", err)
	}
	noPanic(t, "legitimate move", func() {
		if err := fs.Rename("/a/b", "/b2"); err != nil {
			t.Errorf("legitimate move out of a parent refused: %v", err)
		}
	})
}
