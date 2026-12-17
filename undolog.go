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
}

type undoEntry struct {
	off int64
	pre []byte
}

func (u *undoWriter) WriteAt(p []byte, off int64) (int, error) {
	pre := make([]byte, len(p))
	n, err := u.r.ReadAt(pre, off)
	if err != nil && !(errors.Is(err, io.EOF) && n < len(p)) {
		return 0, fmt.Errorf("apfs: journal pre-image at offset %d: %w", off, err)
	}
	// A range past the end of the backing store has no pre-image beyond n
	// bytes; only the part that existed is restored.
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
	uw         *undoWriter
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
	u.uw = &undoWriter{r: v.c.r, w: v.c.w}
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
	v.c.w = u.uw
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
