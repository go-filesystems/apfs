package filesystem_apfs

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// fsckNextObjIDComplaints returns every line of fsck_apfs output that
// complains about apfs_next_obj_id.
func fsckNextObjIDComplaints(out []byte) []string {
	var hits []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if line := sc.Text(); strings.Contains(line, "apfs_next_obj_id") {
			hits = append(hits, line)
		}
	}
	return hits
}

func TestFsckNextObjIDComplaintParser(t *testing.T) {
	out := []byte("Checking volume.\nerror: apfs_next_obj_id is not valid (expected 1135, actual 16)\nok\n")
	if got := fsckNextObjIDComplaints(out); len(got) != 1 {
		t.Fatalf("parser found %d complaints, want 1", len(got))
	}
	if got := fsckNextObjIDComplaints([]byte("The volume was found to be OK\n")); len(got) != 0 {
		t.Fatalf("parser found complaints in clean output: %v", got)
	}
}
