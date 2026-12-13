package filesystem_apfs

// Regression tests for the write path: every on-disk address and length
// that steers a write must be bounded by the container.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
)

// auditHostileImage formats a container, creates one file, then rewrites
// (with valid Fletcher checksums) the file extent's physical block number
// and, optionally, chunk_info[0].ci_block_count. Returns the image path.
func auditHostileImage(t *testing.T, newPhys uint64, chunkBlocks uint32) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "hostile.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "Audit"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateFile(2, "a.txt", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := c.Commit(); err != nil {
		t.Fatal(err)
	}
	bs := v.physicalBlockSize()
	var phys uint64
	found := false
	if err := v.traverseFSTree(func(k, val []byte) error {
		_, typ, jerr := jKeyHeader(k)
		if jerr != nil || typ != jTypeFileExt {
			return nil
		}
		if ext, ok := decodeFileExtent(k, val); ok {
			phys, found = ext.physBlock, true
		}
		return nil
	}); err != nil || !found {
		t.Fatalf("extent not found: %v", err)
	}
	rootPaddr, err := c.omapLookup(v.volOmap, v.apsb.rootTreeOID, v.xidLimit)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := c.readBlock(rootPaddr)
	if err != nil {
		t.Fatal(err)
	}
	// j_file_extent_val: len_and_flags(8) phys_block_num(8) crypto_id(8)
	pat := make([]byte, 16)
	binary.LittleEndian.PutUint64(pat[0:8], bs)
	binary.LittleEndian.PutUint64(pat[8:16], phys)
	i := bytes.Index(blk, pat)
	if i < 0 || bytes.Count(blk, pat) != 1 {
		t.Fatalf("extent value not uniquely located (phys=%d)", phys)
	}
	binary.LittleEndian.PutUint64(blk[i+8:i+16], newPhys)
	sealBlock(blk)
	if _, err := c.w.WriteAt(blk, int64(rootPaddr*bs)); err != nil {
		t.Fatal(err)
	}
	if chunkBlocks != 0 {
		loc, err := c.locateChunkZero()
		if err != nil || loc == nil {
			t.Fatalf("locateChunkZero: %v %v", loc, err)
		}
		binary.LittleEndian.PutUint32(loc.cibBlock[40+16:40+20], chunkBlocks)
		sealBlock(loc.cibBlock)
		if _, err := c.w.WriteAt(loc.cibBlock, int64(loc.cibPaddr*bs)); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// A hostile extent's physical block steers the allocator: the next
// CreateFile writes the caller's payload far outside the container.
func TestAuditWriteOutsideContainer(t *testing.T) {
	const hostilePhys = 1 << 20 // block 1048576 = byte offset 4 GiB in an 8 MiB container
	path := auditHostileImage(t, hostilePhys, 0)
	before, _ := os.Stat(path)
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatalf("hostile image refused at open (good): %v", err)
	}
	defer c.Close()
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatalf("OpenVolume refused (good): %v", err)
	}
	_, cerr := v.CreateFile(2, "b.txt", []byte("PAYLOAD-OUTSIDE"))
	after, _ := os.Stat(path)
	if after.Size() > before.Size() {
		t.Fatalf("image grew from %d to %d bytes: write outside the container (CreateFile err=%v)", before.Size(), after.Size(), cerr)
	}
	if cerr != nil && !errors.Is(cerr, ErrNoSpace) {
		t.Fatalf("CreateFile: unexpected error %v", cerr)
	}
}

// An allocation that cannot fit inside the container is refused with
// ErrNoSpace and never grows the image.
func TestNextFreeBlockRefusesOutsideContainer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "small.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "Small"); err != nil {
		t.Fatal(err)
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
	if _, err := v.nextFreeBlockN(1 << 40); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("huge allocation: got %v, want ErrNoSpace", err)
	}
	if _, err := v.nextFreeBlockN(^uint64(0)); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("overflowing allocation: got %v, want ErrNoSpace", err)
	}
	big := make([]byte, 1<<24) // 16 MiB payload into an 8 MiB container
	if _, err := v.CreateFile(2, "big.bin", big); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("oversized CreateFile: got %v, want ErrNoSpace", err)
	}
}

// A hostile ci_block_count larger than the one-block bitmap makes the
// bitmap index run off the end in markBlocksFreed.
func TestAuditBitmapIndexPanic(t *testing.T) {
	path := auditHostileImage(t, 40000, 0xFFFFFFFF)
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatalf("refused at open (good): %v", err)
	}
	defer c.Close()
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatalf("OpenVolume refused (good): %v", err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("DeleteFile panicked on a hostile bitmap: %v", r)
		}
	}()
	err = v.DeleteFile(2, "a.txt")
	t.Logf("DeleteFile returned err=%v (no panic)", err)
}

// Bomb: a write whose size cannot fit the container is refused, and the
// refusal does not cost memory proportional to the claim (run under a
// soft memory limit so an allocation bomb shows up as a failure).
func TestWriteBombRefusedUnderMemoryLimit(t *testing.T) {
	old := debug.SetMemoryLimit(512 << 20)
	defer debug.SetMemoryLimit(old)
	path := filepath.Join(t.TempDir(), "bomb.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "Bomb"); err != nil {
		t.Fatal(err)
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
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 8; i++ {
		if _, err := v.nextFreeBlockN(uint64(1) << (20 + 4*uint(i))); !errors.Is(err, ErrNoSpace) {
			t.Fatalf("claim of 2^%d blocks: got %v, want ErrNoSpace", 20+4*i, err)
		}
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 64<<20 {
		t.Fatalf("refusing oversized claims allocated %d bytes", grown)
	}
}

// A hostile checkpoint-map entry count must be refused, also where
// count*entrySize would wrap a 32-bit int.
func TestParseCPMEntriesHostileCount(t *testing.T) {
	for _, count := range []uint32{1 << 20, 0x06666667, 0xFFFFFFFF} {
		cpm := make([]byte, 4096)
		binary.LittleEndian.PutUint32(cpm[objPhysSize+4:], count)
		if _, err := parseCPMEntries(cpm); err == nil {
			t.Fatalf("count %#x: accepted, want an error", count)
		}
	}
}

// A shared (cloned) physical extent carries refcnt > 1: deleting one
// owner must keep the blocks allocated and only decrement the count.
func TestDeleteFileHonoursExtentRefcnt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rc.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "RC"); err != nil {
		t.Fatal(err)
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
	oid, err := v.CreateFile(2, "a.txt", []byte("shared"))
	if err != nil {
		t.Fatal(err)
	}
	var phys uint64
	if err := v.traverseFSTree(func(k, val []byte) error {
		if _, typ, jerr := jKeyHeader(k); jerr == nil && typ == jTypeFileExt {
			if ext, ok := decodeFileExtent(k, val); ok {
				phys = ext.physBlock
			}
		}
		return nil
	}); err != nil || phys == 0 {
		t.Fatalf("extent not found: %v", err)
	}
	root, err := v.c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	pat := encodePhysExtValue(1, oid, 1)
	i := bytes.Index(root, pat)
	if i < 0 {
		t.Fatalf("phys_ext record not found in the extent-ref root")
	}
	binary.LittleEndian.PutUint32(root[i+16:i+20], 2)
	sealBlock(root)
	if _, err := c.w.WriteAt(root, int64(v.apsb.extentRefOID*v.physicalBlockSize())); err != nil {
		t.Fatal(err)
	}
	if err := v.DeleteFile(2, "a.txt"); err != nil {
		t.Fatal(err)
	}
	if free, ok, err := c.firstFreeBlockAtOrAfter(phys); err != nil || (ok && free == phys) {
		t.Fatalf("shared extent block %d was freed by the first delete (free=%d ok=%v err=%v)", phys, free, ok, err)
	}
	root, _ = v.c.readBlock(v.apsb.extentRefOID)
	if j := bytes.Index(root, encodePhysExtValue(1, oid, 1)); j < 0 {
		t.Fatalf("refcnt was not decremented to 1")
	}
}
