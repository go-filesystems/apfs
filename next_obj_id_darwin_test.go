//go:build darwin && darwin_compat

package filesystem_apfs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCompatNative_NextObjIDAfterManyCreatesAndDeletes is the reproduction
// of the defect found while reviewing #80: 135 CreateFile, then DeleteFile
// of files 100..109, must not make the real fsck_apfs -n report
// "apfs_next_obj_id is not valid (expected 1135, actual 16)". It runs with
// and without a Commit (the counter must be on disk either way) and with one
// Volume handle or a fresh handle per operation.
func TestCompatNative_NextObjIDAfterManyCreatesAndDeletes(t *testing.T) {
	requireTool(t, "hdiutil")
	requireTool(t, "fsck_apfs")

	// The 135-file rows are the reviewer's reproduction. fsck_apfs stops at
	// the first corrupt tree, so on a build whose extent-ref tree is still
	// rejected (#80) it never reaches apfs_next_obj_id; the 30-file rows keep
	// every tree valid and are the ones that see the counter.
	for _, tc := range []struct {
		name         string
		n, delFrom   int
		delTo        int
		commit       bool
		singleHandle bool
	}{
		{"30files/close-only/one-handle", 30, 20, 25, false, true},
		{"30files/close-only/handle-per-op", 30, 20, 25, false, false},
		{"30files/commit/one-handle", 30, 20, 25, true, true},
		{"135files/close-only/one-handle", 135, 100, 110, false, true},
		{"135files/close-only/handle-per-op", 135, 100, 110, false, false},
		{"135files/commit/one-handle", 135, 100, 110, true, true},
		{"135files/commit/handle-per-op", 135, 100, 110, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nextobj.apfs")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := FormatContainer(path, 1<<25, "NextObj"); err != nil {
				t.Fatalf("FormatContainer: %v", err)
			}
			c, err := OpenContainerRW(path)
			if err != nil {
				t.Fatalf("OpenContainerRW: %v", err)
			}
			shared, err := c.OpenVolume(0)
			if err != nil {
				c.Close()
				t.Fatal(err)
			}
			vol := func() *Volume {
				if tc.singleHandle {
					return shared
				}
				v, err := c.OpenVolume(0)
				if err != nil {
					c.Close()
					t.Fatal(err)
				}
				return v
			}
			for i := 0; i < tc.n; i++ {
				if _, err := vol().CreateFile(2, fmt.Sprintf("f_%03d.txt", i), []byte(fmt.Sprintf("body %d\n", i))); err != nil {
					c.Close()
					t.Fatalf("CreateFile %d: %v", i, err)
				}
			}
			for i := tc.delFrom; i < tc.delTo; i++ {
				if err := vol().DeleteFile(2, fmt.Sprintf("f_%03d.txt", i)); err != nil {
					c.Close()
					t.Fatalf("DeleteFile %d: %v", i, err)
				}
			}
			if tc.commit {
				if err := c.Commit(); err != nil {
					c.Close()
					t.Fatalf("Commit: %v", err)
				}
			}
			if err := c.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}

			out, err := exec.Command("hdiutil", "attach", "-nomount", "-noverify",
				"-imagekey", "diskimage-class=CRawDiskImage", path).CombinedOutput()
			if err != nil {
				t.Fatalf("hdiutil attach: %v\n%s", err, out)
			}
			dev := parseHdiutilAttachContainer(t, out)
			t.Cleanup(func() { exec.Command("hdiutil", "detach", "-force", dev).Run() })

			fsckOut, fsckErr := exec.Command("fsck_apfs", "-n", dev).CombinedOutput()
			t.Logf("fsck_apfs -n (err=%v):\n%s", fsckErr, fsckOut)
			if hits := fsckNextObjIDComplaints(fsckOut); len(hits) != 0 {
				t.Fatalf("fsck_apfs complains about apfs_next_obj_id: %q", hits)
			}
		})
	}
}
