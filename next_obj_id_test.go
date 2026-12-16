package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// objIDFixture formats an image and returns its path.
func objIDFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "oid.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<24, "OID"); err != nil {
		t.Fatal(err)
	}
	return path
}

func openObjIDVolume(t *testing.T, path string) (*Container, *Volume) {
	t.Helper()
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		c.Close()
		t.Fatal(err)
	}
	return c, v
}

// storedNextObjID reads apfs_next_obj_id straight from the APSB block on disk.
func storedNextObjID(t *testing.T, v *Volume) uint64 {
	t.Helper()
	paddr, err := v.c.omapLookup(v.c.containerOmap, v.apsbOID, ^uint64(0))
	if err != nil {
		t.Fatal(err)
	}
	block, err := v.c.readBlock(paddr)
	if err != nil {
		t.Fatal(err)
	}
	return binary.LittleEndian.Uint64(block[apsbNextObjIDOff : apsbNextObjIDOff+8])
}

// setStoredNextObjID overwrites apfs_next_obj_id on disk (a crafted or
// older-version image).
func setStoredNextObjID(t *testing.T, v *Volume, val uint64) {
	t.Helper()
	paddr, err := v.c.omapLookup(v.c.containerOmap, v.apsbOID, ^uint64(0))
	if err != nil {
		t.Fatal(err)
	}
	block, err := v.c.readBlock(paddr)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint64(block[apsbNextObjIDOff:apsbNextObjIDOff+8], val)
	sealBlock(block)
	if _, err := v.c.w.WriteAt(block, int64(paddr*v.physicalBlockSize())); err != nil {
		t.Fatal(err)
	}
}

// maxObjIDInUse is the largest file-system object id any FS-tree record
// carries: the j_key_t id of every record plus every sibling id.
func maxObjIDInUse(t *testing.T, v *Volume) uint64 {
	t.Helper()
	var max uint64
	if err := v.traverseFSTree(func(k, val []byte) error {
		oid, typ, err := jKeyHeader(k)
		if err != nil {
			return nil
		}
		if oid > max {
			max = oid
		}
		if typ == jTypeSibLink && len(k) >= 16 {
			if s := binary.LittleEndian.Uint64(k[8:16]); s > max {
				max = s
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return max
}

func TestNextObjIDAdvancesAndSurvivesReopen(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)

	var handed []uint64
	note := func(id uint64, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		handed = append(handed, id)
	}
	for i := 0; i < 20; i++ {
		note(v.CreateFile(2, fmt.Sprintf("f%02d", i), []byte("x")))
	}
	dir, err := v.CreateDirectory(2, "d", 0o755)
	note(dir, err)
	note(v.CreateSymlink(2, "l", "f00"))
	if err := v.CreateHardlink(handed[0], 2, "hard"); err != nil {
		t.Fatal(err)
	}
	last, lastErr := v.CreateFile(2, "newest", []byte("y"))
	note(last, lastErr)
	// Deleting the newest id leaves no record behind, so a scan alone would
	// let a later allocation hand the same id out again.
	if err := v.DeleteFile(2, "newest"); err != nil {
		t.Fatal(err)
	}

	maxHanded := handed[len(handed)-1]
	for _, id := range handed {
		if id > maxHanded {
			maxHanded = id
		}
	}
	check := func(stage string, v *Volume) {
		t.Helper()
		stored := storedNextObjID(t, v)
		if stored <= maxHanded {
			t.Fatalf("%s: apfs_next_obj_id=%d is not above the highest id handed out (%d)", stage, stored, maxHanded)
		}
		if inUse := maxObjIDInUse(t, v); stored <= inUse {
			t.Fatalf("%s: apfs_next_obj_id=%d is not above the highest id in use (%d)", stage, stored, inUse)
		}
	}
	// No Commit: the counter must already be on disk.
	check("after operations", v)

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c, v = openObjIDVolume(t, path)
	defer c.Close()
	check("after reopen", v)

	again, err := v.CreateFile(2, "after-reopen", []byte("z"))
	if err != nil {
		t.Fatal(err)
	}
	if again <= maxHanded {
		t.Fatalf("id %d handed out after reopen collides with an earlier one (<= %d)", again, maxHanded)
	}
	maxHanded = again
	check("after reopen+create", v)

	if err := c.Commit(); err != nil {
		t.Fatal(err)
	}
	check("after Commit", v)
}

// A second Volume handle on the same volume must see the counter the first
// one advanced, not rescan and hand out the same ids.
func TestNextObjIDSharedBetweenHandles(t *testing.T) {
	path := objIDFixture(t)
	c, v1 := openObjIDVolume(t, path)
	defer c.Close()
	a, err := v1.CreateFile(2, "a", []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v1.DeleteFile(2, "a"); err != nil {
		t.Fatal(err)
	}
	v2, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := v2.CreateFile(2, "b", []byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if b <= a {
		t.Fatalf("second handle reused id: %d then %d", a, b)
	}
}

// An image written before the counter was maintained (apfs_next_obj_id
// lagging the ids in use) is healed by the next allocation.
func TestNextObjIDHealsLaggingCounter(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	for i := 0; i < 5; i++ {
		if _, err := v.CreateFile(2, fmt.Sprintf("f%d", i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	setStoredNextObjID(t, v, 16)
	c.Close()

	c, v = openObjIDVolume(t, path)
	defer c.Close()
	inUse := maxObjIDInUse(t, v)
	id, err := v.CreateFile(2, "healed", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if id <= inUse {
		t.Fatalf("allocated %d, not above the id in use %d", id, inUse)
	}
	if stored := storedNextObjID(t, v); stored <= id {
		t.Fatalf("counter %d not above allocated id %d", stored, id)
	}
}

func TestNextObjIDRefusesCraftedCounters(t *testing.T) {
	cases := []struct {
		name   string
		stored uint64
		refuse bool
	}{
		{"zero", 0, true},
		{"max", math.MaxUint64, true},
		{"2^60", 1 << 60, true},
		{"2^62", 1 << 62, true},
		{"system mark", systemObjIDMark, true},
		{"system mark+1", systemObjIDMark + 1, true},
		{"just below the mark", systemObjIDMark - 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := objIDFixture(t)
			c, v := openObjIDVolume(t, path)
			defer c.Close()
			setStoredNextObjID(t, v, tc.stored)
			before := maxObjIDInUse(t, v)

			id, err := v.CreateFile(2, "x", []byte("x"))
			if tc.refuse {
				if !errors.Is(err, ErrObjectIDSpace) {
					t.Fatalf("CreateFile err = %v, want ErrObjectIDSpace", err)
				}
				if got := storedNextObjID(t, v); got != tc.stored {
					t.Fatalf("refused write changed the counter: %d -> %d", tc.stored, got)
				}
				if after := maxObjIDInUse(t, v); after != before {
					t.Fatalf("refused write changed the tree: max id %d -> %d", before, after)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if id != tc.stored {
				t.Fatalf("id = %d, want the stored counter %d", id, tc.stored)
			}
			if got := storedNextObjID(t, v); got != tc.stored+1 {
				t.Fatalf("counter = %d, want %d", got, tc.stored+1)
			}
		})
	}
}

// The last user id (SYSTEM_OBJ_ID_MARK-1) is handed out once; the counter then
// sits at the mark and the following allocation is refused: ids from the mark
// up are reserved, and an id never exceeds the 60 bits of OBJ_ID_MASK.
func TestNextObjIDRefusesToWrap(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	setStoredNextObjID(t, v, systemObjIDMark-1)

	id, err := v.CreateFile(2, "last", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if id != systemObjIDMark-1 {
		t.Fatalf("id = %#x", id)
	}
	if id&^uint64(0x0fffffffffffffff) != 0 {
		t.Fatalf("id %#x does not fit OBJ_ID_MASK", id)
	}
	if got := storedNextObjID(t, v); got != systemObjIDMark {
		t.Fatalf("counter = %#x, want SYSTEM_OBJ_ID_MARK", got)
	}
	if _, err := v.CreateFile(2, "wrap", []byte("x")); !errors.Is(err, ErrObjectIDSpace) {
		t.Fatalf("CreateFile past the last id: err = %v, want ErrObjectIDSpace", err)
	}
	if got := storedNextObjID(t, v); got != systemObjIDMark {
		t.Fatalf("refused allocation moved the counter to %#x", got)
	}
	// A handle without a persisted counter (cursor in memory only) must
	// refuse at the same boundary.
	mem := &Volume{c: c, scannedNextOID: true, allocOIDCursor: systemObjIDMark - 1}
	if _, err := mem.nextInodeOID(); !errors.Is(err, ErrObjectIDSpace) {
		t.Fatalf("in-memory cursor at mark-1: err = %v, want ErrObjectIDSpace", err)
	}
	mem.allocOIDCursor = math.MaxUint64
	if _, err := mem.nextInodeOID(); !errors.Is(err, ErrObjectIDSpace) {
		t.Fatalf("in-memory cursor at Max: err = %v, want ErrObjectIDSpace", err)
	}
	mem.allocOIDCursor = systemObjIDMark - 2
	if id, err := mem.nextInodeOID(); err != nil || id != systemObjIDMark-1 {
		t.Fatalf("in-memory cursor at mark-2: id=%#x err=%v", id, err)
	}
}

// Commit refuses a counter past SYSTEM_OBJ_ID_MARK instead of rewriting it.
func TestCommitRefusesNextObjIDPastSystemMark(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	setStoredNextObjID(t, v, systemObjIDMark+1)
	if err := c.Commit(); !errors.Is(err, ErrObjectIDSpace) {
		t.Fatalf("Commit err = %v, want ErrObjectIDSpace", err)
	}
	setStoredNextObjID(t, v, systemObjIDMark)
	if err := c.Commit(); err != nil {
		t.Fatalf("Commit with the counter at the mark: %v", err)
	}
}

// Commit never lowers the counter below an id the allocator already spent.
func TestCommitKeepsNextObjIDAboveDeletedIDs(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	if _, err := v.CreateFile(2, "keep", []byte("k")); err != nil {
		t.Fatal(err)
	}
	gone, err := v.CreateFile(2, "gone", []byte("g"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.DeleteFile(2, "gone"); err != nil {
		t.Fatal(err)
	}
	if err := c.Commit(); err != nil {
		t.Fatal(err)
	}
	if stored := storedNextObjID(t, v); stored <= gone {
		t.Fatalf("Commit left apfs_next_obj_id=%d, not above the spent id %d", stored, gone)
	}
}
