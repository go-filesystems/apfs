//go:build darwin && darwin_compat

package filesystem_apfs

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCompatExtentRefTreeCountsPassFsck is the independent oracle for the
// extent-ref root counts (issue 74): it builds the image the reviewer used
// (135 CreateFile, then DeleteFile of files 100..109, which removes records
// from a middle leaf without changing any first key), attaches it and runs
// Apple's `fsck_apfs -n`. The output is parsed here; the exit status is not
// used, because fsck still reports an unrelated finding on our images
// (apfs_next_obj_id) and so exits non-zero.
func TestCompatExtentRefTreeCountsPassFsck(t *testing.T) {
	requireTool(t, "hdiutil")
	requireTool(t, "fsck_apfs")

	path := filepath.Join(t.TempDir(), "extref-fsck.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 64<<20, "ExtRefFsck"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	names := make([]string, 135)
	for i := range names {
		names[i] = fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40))
		if _, err := v.CreateFile(2, names[i], []byte("x")); err != nil {
			c.Close()
			t.Fatalf("CreateFile %d: %v", i, err)
		}
	}
	for _, name := range names[100:110] {
		if err := v.DeleteFile(2, name); err != nil {
			c.Close()
			t.Fatalf("DeleteFile %s: %v", name, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	out, err := exec.Command("hdiutil", "attach", "-nomount", "-noverify",
		"-imagekey", "diskimage-class=CRawDiskImage", path).CombinedOutput()
	if err != nil {
		t.Fatalf("hdiutil attach: %v\n%s", err, out)
	}
	dev := parseHdiutilAttachContainer(t, out)
	defer exec.Command("hdiutil", "detach", "-force", dev).Run()

	// The exit status is deliberately ignored: only the findings count.
	fsckOut, _ := exec.Command("fsck_apfs", "-n", dev).CombinedOutput()
	t.Logf("fsck_apfs output:\n%s", fsckOut)

	if bad := extentRefFsckFindings(string(fsckOut)); len(bad) > 0 {
		t.Fatalf("fsck_apfs reports extent-ref tree findings:\n%s", strings.Join(bad, "\n"))
	}
	if !strings.Contains(string(fsckOut), "Checking the extent ref tree") {
		t.Fatalf("fsck_apfs output never mentions the extent-ref tree, so its check did not run:\n%s", fsckOut)
	}
}

var extentRefFsckRE = regexp.MustCompile(`(?i)(extent.?ref|bt_key_count|bt_node_count|key count|node count)`)

// extentRefFsckFindings returns the problem lines fsck_apfs prints in the
// "Checking the extent ref tree." section (up to the next "** " header),
// plus any line elsewhere that names the extent-ref tree or its counts in an
// error. The unrelated apfs_next_obj_id finding is in another section and is
// not returned.
func extentRefFsckFindings(out string) []string {
	var bad []string
	inSection := false
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "** ") {
			inSection = strings.Contains(trim, "Checking the extent ref tree")
			continue
		}
		l := strings.ToLower(line)
		isProblem := strings.Contains(l, "error") || strings.Contains(l, "warning") ||
			strings.Contains(l, "mismatch") || strings.Contains(l, "invalid") ||
			strings.Contains(l, "expected")
		if isProblem && (inSection || extentRefFsckRE.MatchString(line)) {
			bad = append(bad, line)
		}
	}
	return bad
}
