package filesystem_apfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubMounted pins isMountpoint for one test.
func stubMounted(t *testing.T, mounted bool) {
	t.Helper()
	old := isMountpoint
	t.Cleanup(func() { isMountpoint = old })
	isMountpoint = func(string) bool { return mounted }
}

// A detach that reports success (or a vanished device node) while the path is
// still a mountpoint must never delete the volume's files.
func TestDetach_StillMountedAfterSuccessKeepsFiles(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exists bool
		err    error
	}{
		{"hdiutil success", true, nil},
		{"vanished device node", false, errExit1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDevExists(t, tc.exists)
			stubMounted(t, true)
			stubDetach(t, func(int) ([]byte, error) { return nil, tc.err })
			d, mp := newMountDriver(t)
			err := d.Close()
			if err == nil || !strings.Contains(err.Error(), mp) {
				t.Fatalf("Close = %v, want an error naming the still-mounted path %s", err, mp)
			}
			if _, serr := os.Stat(filepath.Join(mp, "f")); serr != nil {
				t.Fatalf("files of a still-mounted volume were removed: %v", serr)
			}
		})
	}
}

// Even when the path is judged unmounted, only an EMPTY directory goes: a
// directory that still holds files is kept (os.Remove, never RemoveAll).
func TestDetach_UnmountedNonEmptyDirectoryIsNotRemoved(t *testing.T) {
	stubDevExists(t, true)
	stubMounted(t, false)
	stubDetach(t, func(int) ([]byte, error) { return nil, nil })
	d, mp := newMountDriver(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(mp, "f")); err != nil {
		t.Fatalf("a non-empty directory must survive: %v", err)
	}
}

func TestPathIsMountpoint(t *testing.T) {
	if pathIsMountpoint(t.TempDir()) {
		t.Fatal("a plain temp directory is not a mountpoint")
	}
	if pathIsMountpoint(filepath.Join(t.TempDir(), "absent")) {
		t.Fatal("an absent path has nothing to remove")
	}
}
