package filesystem_apfs

import "testing"

// The in-use scan floors the counter with every record's object id, not just
// inodes: a hardlink's sibling ids are drawn from the same allocator and sit
// above every inode id, so a counter that lagged them must still be healed
// above them.
func TestNextObjIDFloorCountsSiblingIDs(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	ino, err := v.CreateFile(2, "a", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CreateHardlink(ino, 2, "b"); err != nil {
		t.Fatal(err)
	}
	setStoredNextObjID(t, v, 16)
	c.Close()

	c, v = openObjIDVolume(t, path)
	defer c.Close()
	inUse := maxObjIDInUse(t, v)
	if inUse <= ino {
		t.Fatalf("fixture: sibling ids (max %d) are not above the inode id %d", inUse, ino)
	}
	id, err := v.nextInodeOID()
	if err != nil {
		t.Fatal(err)
	}
	if id <= inUse {
		t.Fatalf("allocated %d, not above the highest id in use %d (a sibling id)", id, inUse)
	}
}

// A failed write of the counter must fail the allocation and leave the
// cursor and the stored counter where they were.
func TestNextObjIDReportsCounterWriteFault(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	first, err := v.nextInodeOID()
	if err != nil {
		t.Fatal(err)
	}
	before := storedNextObjID(t, v)

	fw := &failNthWriter{inner: v.c.w, failAt: 1}
	v.c.w = fw
	id, err := v.nextInodeOID()
	v.c.w = fw.inner
	if !fw.fired {
		t.Fatal("no write was injected")
	}
	if err == nil {
		t.Fatalf("allocation returned id %d although the counter write failed", id)
	}
	if v.allocOIDCursor != first {
		t.Fatalf("cursor moved to %d after a failed allocation (was %d)", v.allocOIDCursor, first)
	}
	if after := storedNextObjID(t, v); after != before {
		t.Fatalf("stored counter changed %d -> %d on a failed write", before, after)
	}
}

// An APSB whose checksum no longer verifies must fail the allocation, never
// hand out an id from a counter that cannot be trusted.
func TestNextObjIDRefusesCorruptSuperblock(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	paddr, err := v.c.omapLookup(v.c.containerOmap, v.apsbOID, ^uint64(0))
	if err != nil {
		t.Fatal(err)
	}
	block, err := v.c.readBlock(paddr)
	if err != nil {
		t.Fatal(err)
	}
	block[apsbNextObjIDOff] ^= 0xFF // no sealBlock: the checksum is now wrong
	if _, err := v.c.w.WriteAt(block, int64(paddr*v.physicalBlockSize())); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("nextInodeOID panicked on an APSB with a bad checksum instead of returning an error: %v", r)
		}
	}()
	if id, err := v.nextInodeOID(); err == nil {
		t.Fatalf("allocated %d from an APSB with a bad checksum", id)
	}
	// (the recover above turns a panic into a failure)
}
