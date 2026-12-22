//go:build darwin

package filesystem_apfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHdiutil puts a stub named hdiutil first on PATH. The script exits with
// code, so a test can make detach succeed or fail without touching a real
// image.
func fakeHdiutil(t *testing.T, code string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\nexit " + code + "\n"
	if err := os.WriteFile(filepath.Join(dir, "hdiutil"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// A device that is not a /dev/disk node (the pre-#82 parser produced
// "hdiutil:") must be an error, never handed to hdiutil.
func TestDetachErr_RejectsNonDiskNode(t *testing.T) {
	fakeHdiutil(t, "0")
	err := detachErr("hdiutil:")
	if err == nil || !strings.Contains(err.Error(), "not a /dev/disk node") {
		t.Fatalf("detachErr(\"hdiutil:\") = %v, want a not-a-disk-node error", err)
	}
}

// A failing detach of a node that still exists is a leak: it must be reported.
func TestDetachErr_FailedDetachOfLiveNodeIsAnError(t *testing.T) {
	if _, err := os.Stat("/dev/disk0"); err != nil {
		t.Skipf("/dev/disk0 absent: %v", err)
	}
	fakeHdiutil(t, "1")
	if err := detachErr("/dev/disk0"); err == nil {
		t.Fatal("detachErr with a failing hdiutil and a live node returned nil")
	}
}

// A failing detach of a node that is already gone is the second detach of an
// image an earlier explicit detach released: not a leak.
func TestDetachErr_GoneNodeIsIdempotent(t *testing.T) {
	fakeHdiutil(t, "1")
	if err := detachErr("/dev/disk999999"); err != nil {
		t.Fatalf("detachErr of an absent node = %v, want nil", err)
	}
}

func TestDetachErr_SuccessIsNil(t *testing.T) {
	fakeHdiutil(t, "0")
	if err := detachErr("/dev/disk999999"); err != nil {
		t.Fatalf("detachErr success = %v", err)
	}
}
