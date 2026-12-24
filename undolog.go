package filesystem_apfs

import (
	"errors"
	"fmt"
	"io"
)

// undoWriter journals the pre-image of every block range written through it,
// so a multi-step metadata operation that fails half way can put the image
// back as it was.
//
// The driver updates the FS tree in place (it does not stage a new
// checkpoint), so an operation such as an overwriting Rename is a sequence of
// separate writes with reads in between. A read fault after the first write
// used to leave the destination deleted and the source still present. The
// pre-image of a range is read BEFORE the range is written, so a fault while
// journalling fails before that write touched anything; every later failure is
// undone by writing the pre-images back in reverse order.
//
// The Apple File System Reference (Container, "Checkpoints" and "Object
// Maps", copy-on-write B-trees committed by one superblock write) describes
// the atomic form: stage the new tree blocks at free addresses and publish
// them with a single write. This driver has no such commit point, so the
// journal supplies it.
type undoWriter struct {
	r   containerReader
	w   containerWriter
	log []undoEntry
	// slab backs the pre-images; entries slice into it.
	slab []byte

	// bs is the container block size (0 disables the fresh-block skip).
	bs uint64
	// fresh holds the blocks that markBlocksAllocated flipped from free to
	// allocated, in the chunk bitmap, since this journal began. A write that
	// lies wholly inside such blocks needs no pre-image: the rollback writes
	// the bitmap pre-image back (the bitmap write itself is journalled, and a
	// bitmap block is never fresh), which frees the block again, so whatever
	// it held is unreachable and irrelevant.
	fresh map[uint64]struct{}
	// pinned holds the blocks that were ALLOCATED when the journal began and
	// were freed since. Their content must survive a rollback (the rollback
	// makes them allocated again), so a reallocation of one inside the journal
	// does not make it fresh.
	pinned map[uint64]struct{}
}

type undoEntry struct {
	off int64
	pre []byte
}

// noteAlloc records that block went from free to allocated in the bitmap.
func (u *undoWriter) noteAlloc(block uint64) {
	if _, p := u.pinned[block]; p {
		// A pinned block is never fresh, whatever was recorded before.
		delete(u.fresh, block)
		return
	}
	if u.fresh == nil {
		u.fresh = make(map[uint64]struct{})
	}
	u.fresh[block] = struct{}{}
}

// noteFree records that block went from allocated to free in the bitmap. A
// fresh block stays fresh: it was free when the journal began.
func (u *undoWriter) noteFree(block uint64) {
	if _, f := u.fresh[block]; f {
		return
	}
	if u.pinned == nil {
		u.pinned = make(map[uint64]struct{})
	}
	u.pinned[block] = struct{}{}
}

// allFresh reports whether [off, off+n) lies wholly inside fresh blocks.
func (u *undoWriter) allFresh(off int64, n int) bool {
	if u.bs == 0 || n <= 0 || off < 0 || len(u.fresh) == 0 {
		return false
	}
	for b := uint64(off) / u.bs; b <= (uint64(off)+uint64(n)-1)/u.bs; b++ {
		if _, ok := u.fresh[b]; !ok {
			return false
		}
	}
	return true
}

// journalAlloc and journalFree tell every journal on the writer chain (an
// inner journal writes through the outer one) about a bitmap transition. Each
// journal judges "fresh" against its OWN start: a block the outer journal
// allocated is not fresh for an inner journal begun later, because an inner
// rollback must restore the content the outer operation still relies on.
func (c *Container) journalAlloc(block uint64) {
	for w := c.w; ; {
		u, ok := w.(*undoWriter)
		if !ok {
			return
		}
		u.noteAlloc(block)
		w = u.w
	}
}

func (c *Container) journalFree(block uint64) {
	for w := c.w; ; {
		u, ok := w.(*undoWriter)
		if !ok {
			return
		}
		u.noteFree(block)
		w = u.w
	}
}

func (u *undoWriter) WriteAt(p []byte, off int64) (int, error) {
	if u.allFresh(off, len(p)) {
		return u.w.WriteAt(p, off)
	}
	// Pre-images are cut from one slab per journal: a journal usually holds a
	// handful of block-sized writes, and one allocation serves them all.
	if cap(u.slab)-len(u.slab) < len(p) {
		u.slab = make([]byte, 0, 4*len(p))
	}
	pre := u.slab[len(u.slab) : len(u.slab)+len(p) : len(u.slab)+len(p)]
	n, err := u.r.ReadAt(pre, off)
	if err != nil && !(errors.Is(err, io.EOF) && n < len(p)) {
		return 0, fmt.Errorf("apfs: journal pre-image at offset %d: %w", off, err)
	}
	// A range past the end of the backing store has no pre-image beyond n
	// bytes; only the part that existed is restored.
	u.slab = u.slab[:len(u.slab)+len(p)]
	if u.log == nil {
		u.log = make([]undoEntry, 0, 8)
	}
	u.log = append(u.log, undoEntry{off: off, pre: pre[:n]})
	return u.w.WriteAt(p, off)
}

// rollback writes the pre-images back, newest first.
func (u *undoWriter) rollback() error {
	var first error
	for i := len(u.log) - 1; i >= 0; i-- {
		e := u.log[i]
		if len(e.pre) == 0 {
			continue
		}
		if _, err := u.w.WriteAt(e.pre, e.off); err != nil && first == nil {
			first = fmt.Errorf("apfs: roll back write at offset %d: %w", e.off, err)
		}
	}
	u.log = nil
	return first
}

// volumeUndo is the journal of one operation plus the in-memory state that
// the operation may replace.
type volumeUndo struct {
	v          *Volume
	orig       containerWriter
	uw         undoWriter
	rootNode   *btreeNode
	rootInfo   *btreeInfo
	apsb       apsbSuperblock
	hadAPSB    bool
	sb         nxSuperblockNative
	hadSB      bool
	allocCur   uint64
	allocOID   uint64
	volAllocOI uint64
	scanned    bool
	scannedOID bool
}

// beginUndo installs a journalling writer on the container. The caller holds
// c.mu and must call finish exactly once.
func (v *Volume) beginUndo() *volumeUndo {
	u := &volumeUndo{v: v, orig: v.c.w}
	u.uw = undoWriter{r: v.c.r, w: v.c.w}
	if v.c.sb != nil {
		u.uw.bs = uint64(v.c.sb.blockSize)
	}
	u.rootNode, u.rootInfo = v.rootNode, v.rootInfo
	if v.apsb != nil {
		u.apsb, u.hadAPSB = *v.apsb, true
	}
	if v.c.sb != nil {
		u.sb, u.hadSB = *v.c.sb, true
	}
	u.allocCur = v.allocCursor
	u.allocOID = v.c.allocOIDCursor
	u.volAllocOI = v.allocOIDCursor
	u.scanned = v.scannedHighWater
	u.scannedOID = v.scannedNextOID
	v.c.w = &u.uw
	return u
}

// finish removes the journalling writer. When *errp is non-nil the writes made
// since beginUndo are undone and the in-memory state is restored; an error of
// the rollback itself is joined to *errp.
func (u *volumeUndo) finish(errp *error) {
	v := u.v
	v.c.w = u.orig
	if *errp == nil {
		return
	}
	// Join drops a nil rollback error and keeps the original one intact.
	*errp = errors.Join(*errp, u.uw.rollback())
	v.rootNode, v.rootInfo = u.rootNode, u.rootInfo
	if u.hadAPSB && v.apsb != nil {
		*v.apsb = u.apsb
	}
	if u.hadSB && v.c.sb != nil {
		*v.c.sb = u.sb
	}
	v.allocCursor = u.allocCur
	v.c.allocOIDCursor = u.allocOID
	v.allocOIDCursor = u.volAllocOI
	v.scannedHighWater = u.scanned
	v.scannedNextOID = u.scannedOID
}
