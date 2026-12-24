package filesystem_apfs

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func journalBlock(t *testing.T, c *Container, b byte) []byte {
	t.Helper()
	return bytes.Repeat([]byte{b}, int(c.sb.blockSize))
}

// sameImageExceptFreeBlocks compares two images, ignoring the content of the
// blocks the bitmap marks free: a block that is free holds no data, and a
// rolled-back journal does not restore the stale bytes of a block it allocated
// itself (the journal skips its pre-image). Every allocated block and every
// metadata byte is still compared.
func sameImageExceptFreeBlocks(a, b, bitmap []byte, bs, blocks uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for blk := uint64(0); blk*bs < uint64(len(a)); blk++ {
		if blk < blocks && blk/8 < uint64(len(bitmap)) && bitmap[blk/8]&(1<<(blk%8)) == 0 {
			continue
		}
		end := (blk + 1) * bs
		if end > uint64(len(a)) {
			end = uint64(len(a))
		}
		if !bytes.Equal(a[blk*bs:end], b[blk*bs:end]) {
			return false
		}
	}
	return true
}

func journalEntriesAt(uw *undoWriter, off int64, bs int) int {
	n := 0
	for _, e := range uw.log {
		if e.off >= off && e.off < off+int64(bs) {
			n++
		}
	}
	return n
}

// A block allocated inside the journal is written several times and the
// journal rolls back: the image is byte-identical and the allocation count is
// restored, although the journal holds no pre-image of that block.
func TestJournalSkipsPreImageOfBlockAllocatedInside(t *testing.T) {
	path, c, v := formatSplitImage(t)
	defer c.Close()
	bs := int(c.sb.blockSize)
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, free := readAllocState(t, c, v), freeBlockCount(t, c)

	undo := v.beginUndo()
	paddr, _, err := v.allocateNewTreeNode()
	if err != nil {
		t.Fatal(err)
	}
	off := int64(paddr) * int64(bs)
	for i := byte(1); i <= 4; i++ {
		if _, err := c.w.WriteAt(journalBlock(t, c, i), off); err != nil {
			t.Fatal(err)
		}
	}
	if got := journalEntriesAt(&undo.uw, off, bs); got != 0 {
		t.Errorf("%d pre-images journalled for a block allocated inside the journal", got)
	}
	rerr := errors.New("injected")
	undo.finish(&rerr)

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The fresh block itself is free again, its content is not part of the
	// image contract; every other byte must be back.
	a := append([]byte(nil), after...)
	b := append([]byte(nil), img...)
	copy(a[off:off+int64(bs)], make([]byte, bs))
	copy(b[off:off+int64(bs)], make([]byte, bs))
	if !bytes.Equal(a, b) {
		t.Error("the image changed after the rollback")
	}
	if got := freeBlockCount(t, c); got != free {
		t.Errorf("free blocks %d -> %d", free, got)
	}
	now := readAllocState(t, c, v)
	if now.allocCnt != st.allocCnt || !bytes.Equal(now.bitmap, st.bitmap) {
		t.Errorf("allocation accounting changed (count %d -> %d)", st.allocCnt, now.allocCnt)
	}
}

// A block allocated BEFORE the journal keeps its pre-image: written in the
// journal, also when it is freed and reallocated there, it is restored.
func TestJournalKeepsPreImageOfBlockAllocatedBefore(t *testing.T) {
	for _, realloc := range []bool{false, true} {
		path, c, v := formatSplitImage(t)
		bs := int(c.sb.blockSize)
		paddr, _, err := v.allocateNewTreeNode()
		if err != nil {
			t.Fatal(err)
		}
		off := int64(paddr) * int64(bs)
		if _, err := c.w.WriteAt(journalBlock(t, c, 0xAA), off); err != nil {
			t.Fatal(err)
		}
		img, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}

		undo := v.beginUndo()
		if realloc {
			if err := c.markBlocksFreed(paddr, 1); err != nil {
				t.Fatal(err)
			}
			if err := c.markBlocksAllocated(paddr, 1); err != nil {
				t.Fatal(err)
			}
		}
		for i := byte(1); i <= 3; i++ {
			if _, err := c.w.WriteAt(journalBlock(t, c, i), off); err != nil {
				t.Fatal(err)
			}
		}
		if journalEntriesAt(&undo.uw, off, bs) == 0 {
			t.Errorf("realloc=%v: no pre-image journalled for a block allocated before the journal", realloc)
		}
		rerr := errors.New("injected")
		undo.finish(&rerr)
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(img, after) {
			t.Errorf("realloc=%v: the image changed after the rollback", realloc)
		}
		c.Close()
	}
}

// allFresh judges whole-range membership and refuses degenerate ranges.
func TestAllFreshBounds(t *testing.T) {
	u := &undoWriter{bs: 4096}
	if u.allFresh(0, 4096) {
		t.Error("an empty fresh set made a range fresh")
	}
	u.noteAlloc(1)
	u.noteAlloc(2)
	for _, tc := range []struct {
		off  int64
		n    int
		want bool
	}{
		{4096, 4096, true},
		{4096, 8192, true},
		{4096, 8193, false},
		{4095, 2, false},
		{0, 4096, false},
		{4096, 0, false},
		{4096, -1, false},
		{-4096, 4096, false},
	} {
		if got := u.allFresh(tc.off, tc.n); got != tc.want {
			t.Errorf("allFresh(%d, %d) = %v, want %v", tc.off, tc.n, got, tc.want)
		}
	}
	u.bs = 0
	if u.allFresh(4096, 4096) {
		t.Error("a zero block size made a range fresh")
	}
}

// A block allocated inside the journal stays fresh when it is freed and
// allocated again there; one allocated before is pinned and never fresh.
func TestNoteFreeKeepsFreshAndPinsOld(t *testing.T) {
	u := &undoWriter{bs: 4096}
	u.noteAlloc(5)
	u.noteFree(5)
	u.noteAlloc(5)
	if !u.allFresh(5*4096, 4096) {
		t.Error("a block allocated, freed and reallocated inside the journal lost its fresh status")
	}
	u.noteFree(7)
	u.noteAlloc(7)
	if u.allFresh(7*4096, 4096) {
		t.Error("a block allocated before the journal became fresh by a reallocation")
	}
}

// The writer chain: a bitmap transition reaches every journal, and a container
// without a journal ignores it.
func TestJournalNotifiesWholeChain(t *testing.T) {
	_, c, v := formatSplitImage(t)
	defer c.Close()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("journalAlloc/journalFree without a journal panicked: %v", r)
			}
		}()
		c.journalAlloc(9)
		c.journalFree(9)
	}()
	outer := v.beginUndo()
	inner := v.beginUndo()
	c.journalAlloc(11)
	for name, u := range map[string]*undoWriter{"outer": &outer.uw, "inner": &inner.uw} {
		if _, ok := u.fresh[11]; !ok {
			t.Errorf("%s journal did not see the allocation", name)
		}
	}
	c.journalFree(12)
	for name, u := range map[string]*undoWriter{"outer": &outer.uw, "inner": &inner.uw} {
		if _, ok := u.pinned[12]; !ok {
			t.Errorf("%s journal did not see the free", name)
		}
	}
	nilErr := error(nil)
	inner.finish(&nilErr)
	outer.finish(&nilErr)
}
