package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noPanic runs f and turns a panic into an ordinary assertion failure, so a
// deleted bounds guard is reported as a failed assertion, not a crash.
func noPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("%s: panicked (guard missing?): %v", name, p)
		}
	}()
	f()
}

// An empty write on a file with no extents must not allocate one.
func TestOverwriteEmptyOnExtentlessFileAllocatesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "EmptyOW"); err != nil {
		t.Fatalf("FormatContainer: %v", err)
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
	oid, err := v.CreateFile(2, "e", bytes.Repeat([]byte{'x'}, 5000))
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	// Empty the file so it holds no extent at all.
	if err := v.TruncateFile(oid, 0); err != nil {
		t.Fatalf("TruncateFile: %v", err)
	}
	before, err := v.collectFileExtents(oid)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 0 {
		t.Skipf("TruncateFile(0) leaves %d extent(s); precondition not reachable", len(before))
	}
	if err := v.OverwriteFile(oid, nil); err != nil {
		t.Fatalf("OverwriteFile: %v", err)
	}
	ext, err := v.collectFileExtents(oid)
	if err != nil {
		t.Fatal(err)
	}
	if len(ext) != 0 {
		t.Fatalf("empty write allocated %d extent(s)", len(ext))
	}
}

// A file whose inode value ends inside its J_DSTREAM (past size+alloced,
// before total_bytes_written) must make the size update refuse and leave the
// leaf untouched.
func TestUpdateInodeSizeRefusesTruncatedDStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "TruncDS"); err != nil {
		t.Fatalf("FormatContainer: %v", err)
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
	oid, err := v.CreateFile(2, "f", []byte("hello"))
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}
	paddr, leaf, idx, err := v.findFSTreeLeafForKey(encodeInodeKey(oid))
	if err != nil {
		t.Fatal(err)
	}
	node, err := readBTreeNode(leaf)
	if err != nil {
		t.Fatal(err)
	}
	r, err := newNodeReader(node, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, vs, ve, err := nodeValueRange(r, idx)
	if err != nil {
		t.Fatal(err)
	}
	rel, ok := findDStreamSizeOffset(leaf[vs+92 : ve])
	if !ok {
		t.Fatal("no dstream in fixture")
	}
	// Shorten the value in the table of contents: v_len is the 4th u16 of the
	// 8-byte variable-size entry at 56 + table_space.off + idx*8.
	tocOff := 56 + int(binary.LittleEndian.Uint16(leaf[40:42])) + idx*8
	binary.LittleEndian.PutUint16(leaf[tocOff+6:tocOff+8], uint16(92+rel+24))
	sealBlock(leaf)
	if _, err := c.w.WriteAt(leaf, int64(paddr*v.physicalBlockSize())); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("update on a truncated J_DSTREAM panicked instead of refusing: %v", p)
		}
	}()
	err = v.updateInodeSizeAndAllocedOnDisk(oid, 7, 4096)
	if err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("update on a truncated J_DSTREAM: err=%v, want a 'truncated' refusal", err)
	}
}

// The J_DSTREAM patch must refuse a value too short to hold the three stores
// and must write size, alloced and total_bytes_written when it fits.
func TestPatchDStreamBounds(t *testing.T) {
	const base = 92
	for _, c := range []struct {
		name    string
		valLen  int
		rel     int
		wantErr bool
	}{
		{"fits exactly", base + 8 + 32, 8, false},
		{"one byte short", base + 8 + 31, 8, true},
		{"negative rel", base + 64, -1, true},
	} {
		val := make([]byte, c.valLen)
		var err error
		noPanic(t, c.name, func() { err = patchDStreamSizes(val, base, c.rel, 11, 22) })
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", c.name, err, c.wantErr)
			continue
		}
		if err == nil {
			o := base + c.rel
			if binary.LittleEndian.Uint64(val[o:]) != 11 ||
				binary.LittleEndian.Uint64(val[o+8:]) != 22 ||
				binary.LittleEndian.Uint64(val[o+24:]) != 11 {
				t.Errorf("%s: stores not applied", c.name)
			}
		}
	}
}

func TestCheckRenameInode(t *testing.T) {
	mk := func(n int, mode uint16, nlink uint32) []byte {
		b := make([]byte, n)
		if n >= 60 {
			binary.LittleEndian.PutUint32(b[56:60], nlink)
		}
		if n >= 82 {
			binary.LittleEndian.PutUint16(b[80:82], mode)
		}
		return b
	}
	cases := []struct {
		name    string
		val     []byte
		wantErr bool
	}{
		{"short", mk(81, 0, 1), true},
		{"exactly 82 file nlink1", mk(82, 0o100644, 1), false},
		{"file nlink2", mk(82, 0o100644, 2), true},
		{"file nlink0", mk(82, 0o100644, 0), true},
		{"dir with 5 children", mk(82, 0o040755, 5), false},
		{"dir with 0 children", mk(82, 0o040755, 0), false},
	}
	for _, c := range cases {
		var err error
		noPanic(t, c.name, func() { err = checkRenameInode(7, c.val) })
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err=%v wantErr=%v", c.name, err, c.wantErr)
		}
	}
}

func TestDStreamPlausible(t *testing.T) {
	mk := func(pad int, size, alloced uint64) []byte {
		b := make([]byte, pad+16)
		binary.LittleEndian.PutUint64(b[pad:], size)
		binary.LittleEndian.PutUint64(b[pad+8:], alloced)
		return b
	}
	good := mk(4, 100, 4096)
	cases := []struct {
		name string
		blob []byte
		off  int
		want bool
	}{
		{"valid", good, 4, true},
		{"zero pair", mk(0, 0, 0), 0, true},
		{"equal", mk(0, 4096+1, 4096+1), 0, true},
		{"negative offset", good, -1, false},
		{"exactly fits", good, 4, true},
		{"one byte short", good[:len(good)-1], 4, false},
		{"offset past end", good, 5, false},
		{"size > alloced", mk(0, 5000, 4096), 0, false},
		{"size low32 zero", mk(0, 100<<32, 200<<32|1), 0, false},
		{"alloced low32 zero", mk(0, 100, 7<<32), 0, false},
	}
	for _, c := range cases {
		got := !c.want
		noPanic(t, c.name, func() { got = dstreamPlausible(c.blob, c.off) })
		if got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
