package filesystem_apfs

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// #51: an image closed and reopened must accept further writes without
// handing out a block the volume still references.
func TestIssue51WritesAfterReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reopen.apfs")
	fs, err := Format(path, 64<<20, FormatConfig{Label: "R"})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	name := func(p string, i int) string {
		return fmt.Sprintf("/%s%05d-%s", p, i, strings.Repeat("n", 40))
	}
	for i := 0; i < 20; i++ {
		if err := fs.WriteFile(name("a", i), []byte("x"), 0o644); err != nil {
			t.Fatalf("WriteFile a%d: %v", i, err)
		}
	}
	if err := fs.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fs, err = Open(path, 0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer fs.Close()
	for i := 0; i < 600; i++ {
		if err := fs.WriteFile(name("b", i), []byte("x"), 0o644); err != nil {
			t.Fatalf("WriteFile b%d after reopen: %v", i, err)
		}
	}
	ents, err := fs.ListDir("/")
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	if len(ents) != 620 {
		t.Fatalf("ListDir: %d entries, want 620", len(ents))
	}
}
