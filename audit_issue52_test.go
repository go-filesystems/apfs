package filesystem_apfs

import (
	"bytes"
	"path/filepath"
	"testing"
)

// #52 (1): Rename of a directory must not read the nchildren union member as
// a link count.
func TestIssue52RenameDirectoryWithAnyChildCount(t *testing.T) {
	fs, err := Format(filepath.Join(t.TempDir(), "r.apfs"), 8<<20, FormatConfig{Label: "R"})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	defer fs.Close()
	for _, n := range []int{0, 1, 3} {
		src := "/d" + string(rune('0'+n))
		dst := src + "x"
		if err := fs.MkDir(src, 0o755); err != nil {
			t.Fatalf("MkDir %s: %v", src, err)
		}
		for i := 0; i < n; i++ {
			if err := fs.WriteFile(src+"/f"+string(rune('a'+i)), []byte("x"), 0o644); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
		}
		if err := fs.Rename(src, dst); err != nil {
			t.Fatalf("Rename dir with %d children: %v", n, err)
		}
		if _, err := fs.Stat(dst); err != nil {
			t.Fatalf("Stat %s after rename: %v", dst, err)
		}
		if _, err := fs.Stat(src); err == nil {
			t.Fatalf("%s still exists after rename", src)
		}
	}
}

// #52 (2): WriteFile over a file emptied by Truncate(path, 0).
func TestIssue52WriteFilePermIsHonoured(t *testing.T) {
	f, err := Format(filepath.Join(t.TempDir(), "perm.apfs"), 8<<20, FormatConfig{Label: "P"})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	defer f.Close()
	if err := f.WriteFile("/x", []byte("hi"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	st, err := f.Stat("/x")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := st.Mode() & 0o777; got != 0o600 {
		t.Fatalf("perm = %o, want 600", got)
	}
}

func TestIssue52WriteFileAfterTruncateZero(t *testing.T) {
	fs, err := Format(filepath.Join(t.TempDir(), "t.apfs"), 8<<20, FormatConfig{Label: "T"})
	if err != nil {
		t.Fatalf("Format: %v", err)
	}
	defer fs.Close()
	if err := fs.WriteFile("/e", bytes.Repeat([]byte{'x'}, 5000), 0o644); err != nil {
		t.Fatal(err)
	}
	tr, ok := fs.(interface{ Truncate(string, int64) error })
	if !ok {
		t.Skip("Truncate not exposed")
	}
	if err := tr.Truncate("/e", 0); err != nil {
		t.Fatalf("Truncate: %v", err)
	}
	if err := fs.WriteFile("/e", []byte("hello"), 0o644); err != nil {
		t.Fatalf("WriteFile after Truncate(0): %v", err)
	}
	got, err := fs.ReadFile("/e")
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadFile = %q, %v; want hello", got, err)
	}
}
