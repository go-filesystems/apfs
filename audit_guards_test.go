package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Both sides of every bound the audit fixes added: a value on the limit is
// accepted, one past it is refused.

func u32le(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:off+4], v) }

// auditNoPanic is deferred first in a test: a panic from the code under test
// becomes an assertion failure naming the panic, instead of aborting the run.
func auditNoPanic(t *testing.T) {
	t.Helper()
	if p := recover(); p != nil {
		t.Errorf("panicked: %v", p)
	}
}

// hfsForkRaw builds a one-block HFS-header resource fork (decmpfsResourceFork
// layout) holding payload, with the descriptor patched by the caller.
func hfsForkRaw(payload []byte, off, length uint32) []byte {
	const dataOffset = hfsRsrcHeaderSize
	descEnd := dataOffset + 0x14 + 8
	b := make([]byte, descEnd+len(payload))
	binary.BigEndian.PutUint32(b[0:4], dataOffset)
	u32le(b, dataOffset+0x10, 1)
	u32le(b, dataOffset+0x14, off)
	u32le(b, dataOffset+0x18, length)
	copy(b[descEnd:], payload)
	return b
}

func TestAuditDecmpfsResourceForkBounds(t *testing.T) {
	defer auditNoPanic(t)
	// The payload starts at dataOffset+0x1c; descriptor offsets are relative to
	// dataOffset+4, so a payload at +0x18 is the first byte after the descriptor.
	const rel = 0x18
	ok := hfsForkRaw([]byte("abc"), rel, 3)
	out, err := decmpfsResourceFork(ok, decmpfsTypeRawResource, 3)
	if err != nil || string(out) != "abc" {
		t.Fatalf("chunk ending on the last byte: %q, %v", out, err)
	}
	for name, d := range map[string][2]uint32{
		"end one past the fork": {rel, 4},
		"wrapping 32-bit sum":   {0xFFFFFFF0, 0x20},
		"start past the fork":   {0xFFFFFFFF, 0},
	} {
		if _, err := decmpfsResourceFork(hfsForkRaw([]byte("abc"), d[0], d[1]), decmpfsTypeRawResource, 3); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func appleTable(entries []uint32, tail []byte) []byte {
	b := make([]byte, 4*len(entries)+len(tail))
	for i, e := range entries {
		u32le(b, i*4, e)
	}
	copy(b[4*len(entries):], tail)
	return b
}

func TestAuditDecmpfsAppleTableBounds(t *testing.T) {
	defer auditNoPanic(t)
	raw := []byte{0xFF, 'a', 'b'}
	// one block, [8, 11): ends exactly on the last byte
	out, err := decmpfsResourceForkAppleOffsetTable(appleTable([]uint32{8, 11}, raw), decmpfsTypeLZVNResource, 2)
	if err != nil || string(out) != "ab" {
		t.Fatalf("valid fork: %q, %v", out, err)
	}
	// block end one past the fork
	if _, err := decmpfsResourceForkAppleOffsetTable(appleTable([]uint32{8, 12}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("block end past the fork accepted")
	}
	// block end before its start
	if _, err := decmpfsResourceForkAppleOffsetTable(appleTable([]uint32{8, 4}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("end < start accepted")
	}
	// table start one past the fork: refused; exactly at its end: accepted
	if _, err := decmpfsResourceForkAppleOffsetTable(make([]byte, 11), decmpfsTypeLZVNResource, 0); err == nil {
		t.Error("table start past the fork accepted")
	}
	tbl := appleTable([]uint32{12, 12, 12}, nil)
	if _, err := decmpfsResourceForkAppleOffsetTable(tbl, decmpfsTypeLZVNResource, 0); err != nil {
		t.Errorf("table ending on the fork end refused: %v", err)
	}
	// a 32-bit-negative start
	if _, err := decmpfsResourceForkAppleOffsetTable(appleTable([]uint32{0x80000000, 12}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("start 0x80000000 accepted")
	}
}

// hfsTable builds a legacy 0x100-header fork: LE block count at 0x100, then
// (n+1) offsets relative to 0x100, then payload.
func hfsTable(entries []uint32, payload []byte) []byte {
	const base = hfsRsrcHeaderSize
	b := make([]byte, base+4+4*len(entries)+len(payload))
	binary.BigEndian.PutUint32(b[0:4], base)
	u32le(b, base, uint32(len(entries)-1))
	for i, e := range entries {
		u32le(b, base+4+i*4, e)
	}
	copy(b[base+4+4*len(entries):], payload)
	return b
}

func TestAuditDecmpfs0x100TableBounds(t *testing.T) {
	defer auditNoPanic(t)
	raw := []byte{0xFF, 'a', 'b'}
	// table ends at 0x100+4+8 = 0x10C; payload [0xC, 0xF)
	out, err := decmpfsResourceForkOffsetTable0x100(hfsTable([]uint32{0xC, 0xF}, raw), decmpfsTypeLZVNResource, 2)
	if err != nil || string(out) != "ab" {
		t.Fatalf("valid fork: %q, %v", out, err)
	}
	if _, err := decmpfsResourceForkOffsetTable0x100(hfsTable([]uint32{0xC, 0x10}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("end one past the fork accepted")
	}
	if _, err := decmpfsResourceForkOffsetTable0x100(hfsTable([]uint32{0xB, 0xC}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("start inside the offset table accepted")
	}
	if _, err := decmpfsResourceForkOffsetTable0x100(hfsTable([]uint32{0xF, 0xC}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("end < start accepted")
	}
	if _, err := decmpfsResourceForkOffsetTable0x100(hfsTable([]uint32{0xC, 0xFFFFFFF0}, raw), decmpfsTypeLZVNResource, 2); err == nil {
		t.Error("huge end accepted")
	}
}

func TestAuditNXSuperblockCheckpointAreas(t *testing.T) {
	// writeNXSB gives a 1024-block container.
	build := func(mut func(b []byte)) error {
		b := make([]byte, 4096)
		writeNXSB(b, 1, []uint64{100})
		mut(b)
		_, err := readNXSuperblock(b)
		return err
	}
	put32 := func(off int, v uint32) func([]byte) {
		return func(b []byte) { binary.LittleEndian.PutUint32(b[off:off+4], v) }
	}
	for _, area := range []struct {
		name                              string
		blocks, base, next, index, length int
	}{
		{"desc", 104, 112, 128, 136, 140},
		{"data", 108, 120, 132, 144, 148},
	} {
		area := area
		setArea := func(base uint64, blocks, next, index, length uint32) func([]byte) {
			return func(b []byte) {
				binary.LittleEndian.PutUint64(b[area.base:area.base+8], base)
				put32(area.blocks, blocks)(b)
				put32(area.next, next)(b)
				put32(area.index, index)(b)
				put32(area.length, length)(b)
			}
		}
		cases := []struct {
			name string
			mut  func([]byte)
			ok   bool
		}{
			{"ends on the last block", setArea(1000, 24, 0, 0, 0), true},
			{"one block past the container", setArea(1000, 25, 0, 0, 0), false},
			{"base past the container", setArea(2000, 1, 0, 0, 0), false},
			{"next == blocks", setArea(10, 8, 8, 0, 0), true},
			{"next > blocks", setArea(10, 8, 9, 0, 0), false},
			{"index+len == blocks", setArea(10, 8, 0, 4, 4), true},
			{"ring buffer wraps (index+len > blocks)", setArea(10, 8, 0, 4, 5), true},
			{"len > blocks", setArea(10, 8, 0, 0, 9), false},
			{"index > blocks", setArea(10, 8, 0, 9, 0), false},
			{"index huge", setArea(10, 8, 0, 0xFFFFFFFF, 2), false},
			{"tree-described area is left alone", setArea(5, 0x80000000|3, 0xFFFFFFFF, 0, 0), true},
			{"top bit of the base without the flag", setArea(1<<63|5, 8, 0, 0, 0), false},
		}
		for _, c := range cases {
			err := build(c.mut)
			if (err == nil) != c.ok {
				t.Errorf("%s %s: err=%v, want ok=%v", area.name, c.name, err, c.ok)
			}
		}
		// An unknown container size (0) cannot bound the base.
		if err := build(func(b []byte) {
			binary.LittleEndian.PutUint64(b[40:48], 0)
			setArea(5000, 8, 0, 0, 0)(b)
		}); err != nil {
			t.Errorf("%s: blockCount 0 refused: %v", area.name, err)
		}
	}
}

func TestAuditBlockRangeAndLimit(t *testing.T) {
	c := &Container{sb: &nxSuperblockNative{blockSize: 4096, blockCount: 100}}
	if got := c.blockLimit(); got != 100 {
		t.Fatalf("blockLimit = %d, want 100", got)
	}
	for _, tc := range []struct {
		block, count uint64
		want         bool
	}{
		{99, 1, true}, {99, 2, false}, {0, 100, true}, {0, 101, false},
		{100, 0, true}, {101, 0, false}, {^uint64(0), 2, false}, {1, ^uint64(0), false},
	} {
		if got := c.blockRangeInContainer(tc.block, tc.count); got != tc.want {
			t.Errorf("blockRangeInContainer(%d, %d) = %v, want %v", tc.block, tc.count, got, tc.want)
		}
	}
	if got := (&Container{sb: &nxSuperblockNative{blockCount: 100}}).blockLimit(); got != 0 {
		t.Errorf("zero block size: blockLimit = %d, want 0", got)
	}
	// The backing store caps a superblock that claims more than the image has.
	rc, _ := auditFreshVolume(t)
	have := uint64(rc.imageSize()) / uint64(rc.sb.blockSize)
	rc.sb.blockCount = have + 1000
	if got := rc.blockLimit(); got != have {
		t.Errorf("claim above the image: blockLimit = %d, want %d", got, have)
	}
	rc.sb.blockCount = have - 1
	if got := rc.blockLimit(); got != have-1 {
		t.Errorf("claim below the image: blockLimit = %d, want %d", got, have-1)
	}
}

func TestAuditChunkContains(t *testing.T) {
	l := &chunkZeroLocation{chunkAddr: 10, chunkBlocks: 8}
	for _, tc := range []struct {
		block, count uint64
		want         bool
	}{
		{10, 8, true}, {10, 9, false}, {9, 1, false}, {10, 1, true}, {17, 1, true},
		{17, 2, false}, {18, 0, true}, {19, 0, false}, {10, ^uint64(0), false}, {0, 1, false},
	} {
		if got := l.contains(tc.block, tc.count); got != tc.want {
			t.Errorf("contains(%d, %d) = %v, want %v", tc.block, tc.count, got, tc.want)
		}
	}
}

// A chunk claiming a huge block count must not let a block below chunkAddr
// wrap around into range.
func TestAuditChunkContainsHugeChunk(t *testing.T) {
	l := &chunkZeroLocation{chunkAddr: 10, chunkBlocks: ^uint64(0)}
	if l.contains(8, 1) {
		t.Error("block below the chunk accepted")
	}
	if !l.contains(10, 1) {
		t.Error("first block of the chunk refused")
	}
}

// Requests for more than one block are not rescued by the reuse pass, and a
// hostile extent does not prevent them from being served inside the container.
func TestAuditHostileExtentMultiBlockAllocation(t *testing.T) {
	path := auditHostileImage(t, 1<<20, 0)
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := v.nextFreeBlockN(2)
	if err != nil {
		t.Fatalf("2-block allocation failed because of a hostile extent: %v", err)
	}
	if !c.blockRangeInContainer(blk, 2) {
		t.Fatalf("allocated range at %d outside the container", blk)
	}
}

// An offset-table start beyond the fork is refused up front, as a truncated
// table (not by a later per-block check).
func TestAuditDecmpfsAppleTableStartPastFork(t *testing.T) {
	defer auditNoPanic(t)
	tbl := appleTable([]uint32{16, 16}, nil) // 8 bytes, table claims to end at 16
	_, err := decmpfsResourceForkAppleOffsetTable(tbl, decmpfsTypeLZVNResource, 0)
	if err == nil || !strings.Contains(err.Error(), "offset table truncated") {
		t.Errorf("table start past the fork: got %v, want an offset-table-truncated refusal", err)
	}
}

// A failure to read the allocation bitmap while allocating is returned, not
// swallowed into a bump allocation that ignores the bitmap.
func TestAuditAllocationSurfacesBitmapReadFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rd.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "RD"); err != nil {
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
	if _, err := v.nextFreeBlockN(1); err != nil {
		t.Fatalf("baseline allocation: %v", err)
	}
	v.scannedHighWater = true
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := v.nextFreeBlockN(1); err == nil {
		t.Fatal("allocation succeeded although the bitmap could not be read")
	}
}

// When the bitmap has exactly one free block left, the allocation after it is
// refused: a cursor sitting on an allocated block is not a free block.
func TestAuditAllocationRefusesWhenBitmapExhausted(t *testing.T) {
	c, v := auditFreshVolume(t)
	first, err := v.nextFreeBlockN(1)
	if err != nil {
		t.Fatal(err)
	}
	limit := c.blockLimit()
	if err := c.markBlocksAllocated(first+1, limit-first-1); err != nil {
		t.Fatal(err)
	}
	v.allocCursor = 0
	got, err := v.nextFreeBlockN(1)
	if err != nil || got != first {
		t.Fatalf("last free block: got %d, %v; want %d", got, err, first)
	}
	if err := c.markBlocksAllocated(got, 1); err != nil {
		t.Fatal(err)
	}
	if b, err := v.nextFreeBlockN(1); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("allocation on an exhausted bitmap: got block %d, %v; want ErrNoSpace", b, err)
	}
}

// Commit refuses a checkpoint area described by a tree: it has no raw address.
func TestAuditCommitRefusesNonContiguousArea(t *testing.T) {
	for _, desc := range []bool{true, false} {
		c, _ := auditFreshVolume(t)
		if desc {
			c.sb.xpDescBlocks |= 0x80000000
		} else {
			c.sb.xpDataBlocks |= 0x80000000
		}
		if err := c.Commit(); err == nil || !strings.Contains(err.Error(), "non-contiguous") {
			t.Errorf("desc=%v: Commit = %v, want a non-contiguous refusal", desc, err)
		}
	}
}

// markBlocksAllocated / markBlocksFreed leave the bitmap alone, and do not
// panic, for a range the chunk does not cover.
func TestAuditMarkBlocksOutsideChunk(t *testing.T) {
	c, _ := auditFreshVolume(t)
	loc, err := c.locateChunkZero()
	if err != nil || loc == nil {
		t.Fatalf("locateChunkZero: %v %v", loc, err)
	}
	before := append([]byte(nil), loc.bitmap...)
	for name, f := range map[string]func(block, count uint64) error{
		"markBlocksAllocated": c.markBlocksAllocated,
		"markBlocksFreed":     c.markBlocksFreed,
	} {
		for _, r := range [][2]uint64{
			{loc.chunkAddr + loc.chunkBlocks, 1},
			{loc.chunkAddr + loc.chunkBlocks - 1, 2},
			{loc.chunkAddr, ^uint64(0)},
		} {
			func() {
				defer func() {
					if p := recover(); p != nil {
						t.Errorf("%s(%d, %d) panicked: %v", name, r[0], r[1], p)
					}
				}()
				if err := f(r[0], r[1]); err != nil {
					t.Errorf("%s(%d, %d): %v", name, r[0], r[1], err)
				}
			}()
		}
	}
	after, err := c.locateChunkZero()
	if err != nil || after == nil || string(after.bitmap) != string(before) {
		t.Fatalf("bitmap changed by an out-of-chunk mark (err %v)", err)
	}
}

// A hostile extent outside the container must neither steer the allocator
// outside the container nor starve allocation inside it.
func TestAuditHostileExtentDoesNotSteerAllocator(t *testing.T) {
	path := auditHostileImage(t, 1<<20, 0)
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := v.nextFreeBlock()
	if err != nil {
		t.Fatalf("allocation failed because of a hostile extent: %v", err)
	}
	if !c.blockRangeInContainer(blk, 1) {
		t.Fatalf("allocated block %d outside the container", blk)
	}
}

func TestAuditParseCPMEntriesBounds(t *testing.T) {
	// A 4096-byte block holds (4096-40)/40 = 101 entries.
	for count, ok := range map[uint32]bool{0: true, 101: true, 102: false, 0xFFFFFFFF: false} {
		cpm := make([]byte, 4096)
		binary.LittleEndian.PutUint32(cpm[objPhysSize+4:], count)
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("count %d: panicked: %v", count, p)
				}
			}()
			entries, err := parseCPMEntries(cpm)
			if (err == nil) != ok {
				t.Errorf("count %d: err=%v, want ok=%v", count, err, ok)
			}
			if ok && len(entries) != int(count) {
				t.Errorf("count %d: got %d entries", count, len(entries))
			}
		}()
	}
}

// failNthWriter fails exactly one write (the failAt-th after arming).
type failNthWriter struct {
	inner  containerWriter
	failAt int
	n      int
	fired  bool
}

func (f *failNthWriter) WriteAt(p []byte, off int64) (int, error) {
	f.n++
	if f.n == f.failAt {
		f.fired = true
		return 0, errors.New("injected write failure")
	}
	return f.inner.WriteAt(p, off)
}

func auditFreshVolume(t *testing.T) (*Container, *Volume) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "w.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "W"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	return c, v
}

// A write that fails while an extent is released (extent-ref record, bitmap,
// spaceman, allocation count) must surface as an error, never be swallowed.
func TestAuditFreedExtentWriteFailureSurfaces(t *testing.T) {
	ops := map[string]func(t *testing.T, v *Volume, arm func()) error{
		"DeleteFile": func(t *testing.T, v *Volume, arm func()) error {
			if _, err := v.CreateFile(2, "a.txt", make([]byte, 5000)); err != nil {
				t.Fatal(err)
			}
			arm()
			return v.DeleteFile(2, "a.txt")
		},
		"TruncateFile(0)": func(t *testing.T, v *Volume, arm func()) error {
			oid, err := v.CreateFile(2, "a.txt", make([]byte, 5000))
			if err != nil {
				t.Fatal(err)
			}
			arm()
			return v.TruncateFile(oid, 0)
		},
		"SetXAttrStream replace": func(t *testing.T, v *Volume, arm func()) error {
			oid, err := v.CreateFile(2, "a.txt", []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			if err := v.SetXAttrStream(oid, "user.big", make([]byte, 5000)); err != nil {
				t.Fatal(err)
			}
			arm()
			return v.SetXAttrStream(oid, "user.big", make([]byte, 6000))
		},
	}
	for name, op := range ops {
		name, op := name, op
		t.Run(name, func(t *testing.T) {
			fired := 0
			for k := 1; k <= 60; k++ {
				c, v := auditFreshVolume(t)
				fw := &failNthWriter{inner: c.w, failAt: k}
				err := op(t, v, func() { c.w = fw })
				if fw.fired {
					fired++
					if err == nil {
						t.Errorf("write #%d failed but %s returned nil", k, name)
					}
				}
			}
			if fired == 0 {
				t.Fatalf("%s: no write was ever injected", name)
			}
		})
	}
}
