package filesystem_apfs

import (
	"errors"
	"os"
	"testing"
)

// hostileExtentFixture opens the audit image whose file extent points at
// block 2^20 (4 GiB, outside the 8 MiB container) and returns the volume,
// the file's object id and the image path.
func hostileExtentFixture(t *testing.T) (*Volume, uint64, string) {
	t.Helper()
	path := auditHostileImage(t, 1<<20, 0)
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatalf("OpenVolume: %v", err)
	}
	var oid uint64
	if err := v.traverseFSTree(func(k, val []byte) error {
		id, typ, err := jKeyHeader(k)
		if err == nil && typ == jTypeFileExt {
			oid = id
		}
		return nil
	}); err != nil || oid == 0 {
		t.Fatalf("no file extent record: %v", err)
	}
	return v, oid, path
}

func imageSizeOf(t *testing.T, path string) int64 {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Size()
}

// An extent record pointing past the container must make OverwriteFile
// refuse, and the image must not grow (nothing written at 4 GiB).
func TestAuditOverwriteFileRefusesExtentOutsideContainer(t *testing.T) {
	v, oid, path := hostileExtentFixture(t)
	before := imageSizeOf(t, path)
	err := v.OverwriteFile(oid, []byte("OUTSIDE"))
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("OverwriteFile err = %v, want ErrNoSpace", err)
	}
	if after := imageSizeOf(t, path); after != before {
		t.Fatalf("image grew %d -> %d: bytes were written outside the container", before, after)
	}
}

// Same for WriteFile (WriteFileInPlace).
func TestAuditWriteFileRefusesExtentOutsideContainer(t *testing.T) {
	v, oid, path := hostileExtentFixture(t)
	ino, err := v.FindInode(oid)
	if err != nil {
		t.Fatalf("FindInode: %v", err)
	}
	before := imageSizeOf(t, path)
	err = v.WriteFile(ino, []byte("OUTSIDE"))
	if !errors.Is(err, ErrNoSpace) {
		t.Fatalf("WriteFile err = %v, want ErrNoSpace", err)
	}
	if after := imageSizeOf(t, path); after != before {
		t.Fatalf("image grew %d -> %d: bytes were written outside the container", before, after)
	}
}
