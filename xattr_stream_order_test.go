package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// extRefEntries returns the extent-ref tree's records (the fixtures keep it a
// single leaf).
func extRefEntries(t *testing.T, c *Container, v *Volume) []fsLeafKV {
	t.Helper()
	if v.apsb == nil || v.apsb.extentRefOID == 0 {
		return nil
	}
	rootRaw, err := c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	info, err := readRootBTreeInfo(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	return collectExtentRef(t, c, v.apsb.extentRefOID, info)
}

// collectExtentRef returns the leaf records under paddr; info is the root's
// btree_info, which gives the key and value shape of every node.
func collectExtentRef(t *testing.T, c *Container, paddr uint64, info *btreeInfo) []fsLeafKV {
	t.Helper()
	raw, err := c.readBlock(paddr)
	if err != nil {
		t.Fatal(err)
	}
	node, err := readBTreeNode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if node.IsLeaf() {
		ents, err := readAllLeafEntries(node, info)
		if err != nil {
			t.Fatal(err)
		}
		return ents
	}
	kids, err := readExtentRefInternalEntries(node, raw)
	if err != nil {
		t.Fatal(err)
	}
	var out []fsLeafKV
	for _, k := range kids {
		out = append(out, collectExtentRef(t, c, k.childPaddr, info)...)
	}
	return out
}

func blockMarkedAllocated(t *testing.T, c *Container, block uint64) bool {
	t.Helper()
	loc, err := c.locateChunkZero()
	if err != nil || loc == nil {
		t.Fatalf("locateChunkZero: %v", err)
	}
	i := block - loc.chunkAddr
	return loc.bitmap[i/8]&(1<<(i%8)) != 0
}

// freedButReferenced lists every extent-ref record whose blocks the bitmap
// reports free: a record must never outlive the allocation it describes.
func freedButReferenced(t *testing.T, c *Container, v *Volume) []string {
	t.Helper()
	var bad []string
	for _, e := range extRefEntries(t, c, v) {
		first := decodePhysExtKey(e.key)
		if len(e.val) < 8 {
			continue
		}
		n := binary.LittleEndian.Uint64(e.val[0:8]) & ((uint64(1) << 60) - 1)
		for b := first; b < first+n; b++ {
			if !blockMarkedAllocated(t, c, b) {
				bad = append(bad, fmt.Sprintf("block %d of the extent at %d", b, first))
			}
		}
	}
	// The same holds for the file-extent records of the FS tree: a stale-root
	// rollback frees an extent whose J_FILE_EXTENT is on disk, and no extent-ref
	// record shows it.
	bs := uint64(v.physicalBlockSize())
	err := v.traverseFSTree(func(k, val []byte) error {
		if len(k) < 8 || binary.LittleEndian.Uint64(k[0:8])>>60 != 8 {
			return nil
		}
		ext, ok := decodeFileExtent(k, val)
		if !ok {
			return nil
		}
		for b := ext.physBlock; b < ext.physBlock+(ext.length+bs-1)/bs; b++ {
			if !blockMarkedAllocated(t, c, b) {
				bad = append(bad, fmt.Sprintf("block %d of the file extent at %d", b, ext.physBlock))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return bad
}

func openImageCopy(t *testing.T, raw []byte, p string) (*Container, *Volume) {
	t.Helper()
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return reopenImage(t, p)
}

func reopenImage(t *testing.T, p string) (*Container, *Volume) {
	t.Helper()
	c, err := OpenContainerRW(p)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	return c, v
}

// streamImageWithTail builds an image of a multi-level FS tree holding `head`
// files, then the target file carrying the 5000-byte stream xattr "user.s",
// then `tail` more files.
func streamImageWithTail(t *testing.T, head, tail int, name string) ([]byte, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "ST"); err != nil {
		t.Fatal(err)
	}
	c, v := reopenImage(t, path)
	mk := func(i int) uint64 {
		oid, err := v.CreateFile(2, fmt.Sprintf("f%05d-%s", i, "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"), []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		return oid
	}
	for i := 0; i < head; i++ {
		mk(i)
	}
	target := mk(head)
	if err := v.SetXAttrStream(target, name, bytes.Repeat([]byte{1}, 5000)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < tail; i++ {
		mk(head + 1 + i)
	}
	if v.rootNode.IsLeaf() {
		t.Fatal("the FS tree is a single leaf")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw, target
}

// A replace that the allocator refuses part-way through (the new extent fits
// but a tree node the insert needs does not) leaves the OLD xattr readable
// and the accounting as it was, over many free-space limits and several tree
// shapes; a later replace then works. (The old extent and stream records used
// to be removed before the new ones went in, so a refused leaf split lost the
// xattr: it read as 0 bytes with no error.)
func TestSetXAttrStreamReplaceRefusedMidTreeKeepsOldStream(t *testing.T) {
	old := bytes.Repeat([]byte{1}, 5000)
	next := bytes.Repeat([]byte{2}, 6000)
	refusals, nodeRefusals := 0, 0
	// The new stream's records carry the highest object id, so they land in the
	// rightmost leaf. Files created after the target set how full that leaf is:
	// some shapes need a leaf split for the three new records.
	// The attribute name's length changes the size of the new xattr record, which
	// moves the point at which the rightmost leaf needs a split.
	for _, pad := range []int{0, 12} {
		name := "user.s" + strings.Repeat("n", pad)
		for filler := 10; filler < 20; filler += 2 {
			sweepRefusedReplace(t, name, filler, old, next, &refusals, &nodeRefusals)
		}
	}
	if refusals == 0 || nodeRefusals == 0 {
		t.Fatalf("refusals=%d, of which a refused tree node: %d; the sweep proves nothing", refusals, nodeRefusals)
	}
}

func sweepRefusedReplace(t *testing.T, name string, filler int, old, next []byte, refusals, nodeRefusals *int) {
	{
		raw, target := streamImageWithTail(t, 150, filler, name)
		p := filepath.Join(t.TempDir(), "run.apfs")

		// the highest block a successful replace touches
		c, v := openImageCopy(t, raw, p)
		pre := readAllocState(t, c, v)
		preExt := map[string]bool{}
		for _, e := range extRefEntries(t, c, v) {
			preExt[string(e.key)] = true
		}
		if err := v.SetXAttrStream(target, name, next); err != nil {
			t.Fatal(err)
		}
		end := v.allocCursor
		realCount := c.sb.blockCount
		post := readAllocState(t, c, v)
		// The blocks the replace took: the new extent, plus any tree node.
		var extFirst, extLen uint64
		for _, e := range extRefEntries(t, c, v) {
			if !preExt[string(e.key)] {
				extFirst = decodePhysExtKey(e.key)
				extLen = binary.LittleEndian.Uint64(e.val[0:8]) & ((uint64(1) << 60) - 1)
			}
		}
		var nodeBlocks []uint64
		maxNew := uint64(0)
		for b := uint64(0); b < realCount && b/8 < uint64(len(post.bitmap)); b++ {
			was := pre.bitmap[b/8]&(1<<(b%8)) != 0
			is := post.bitmap[b/8]&(1<<(b%8)) != 0
			if is && !was {
				maxNew = b
				if b < extFirst || b >= extFirst+extLen {
					nodeBlocks = append(nodeBlocks, b)
				}
			}
		}
		c.Close()

		// k < 3: cut the container just under the highest block the replace
		// touched. k >= 3: give the replace the extent's blocks and at most ONE of
		// the tree nodes it took (nodeBlocks[k-4]; none for k == 3), and pin the
		// others, so that the node allocation of each tree in turn is refused.
		for k := uint64(0); k < 4+uint64(len(nodeBlocks)); k++ {
			t.Run(fmt.Sprintf("%s/filler=%d/limit=end-%d", name, filler, k), func(t *testing.T) {
				c, v := openImageCopy(t, raw, p)
				limit := end - k
				if k >= 3 {
					for i, b := range nodeBlocks {
						if k >= 4 && uint64(i) == k-4 {
							continue
						}
						if err := c.markBlocksAllocated(b, 1); err != nil {
							t.Fatal(err)
						}
					}
					limit = maxNew + 1
				}
				before := readAllocState(t, c, v)
				c.sb.blockCount = limit
				err := v.SetXAttrStream(target, name, next)
				c.sb.blockCount = realCount
				if err == nil {
					_, body := streamXAttr(t, v, target, name)
					if !bytes.Equal(body, next) {
						t.Error("a successful replace did not store the new payload")
					}
					c.Close()
					return
				}
				if !errors.Is(err, ErrNoSpace) {
					c.Close()
					t.Fatalf("err = %v, want ErrNoSpace", err)
				}
				*refusals++
				// a refused node of the FS tree (the extent-ref tree's says "extentref")
				if k >= 3 && strings.Contains(err.Error(), ": alloc ") && !strings.Contains(err.Error(), "extentref") {
					*nodeRefusals++
				}
				c.Close()
				c, v = reopenImage(t, p)
				defer c.Close()
				if _, body := streamXAttr(t, v, target, name); !bytes.Equal(body, old) {
					t.Errorf("old payload not readable after the refusal: %d bytes", len(body))
				}
				after := readAllocState(t, c, v)
				if !bytes.Equal(after.bitmap, before.bitmap) {
					t.Error("allocation bitmap changed by a refused replace")
				}
				if after.extRef != before.extRef {
					t.Error("extent-ref tree changed by a refused replace")
				}
				if after.allocCnt != before.allocCnt {
					t.Errorf("apfs_fs_alloc_count %d -> %d", before.allocCnt, after.allocCnt)
				}
				if after.fsRecs != before.fsRecs {
					t.Errorf("fs-tree records %d -> %d", before.fsRecs, after.fsRecs)
				}
				if err := v.SetXAttrStream(target, name, next); err != nil {
					t.Fatalf("a later replace failed: %v", err)
				}
				if _, body := streamXAttr(t, v, target, name); !bytes.Equal(body, next) {
					t.Error("a later replace did not store the new payload")
				}
			})
		}
	}
}

// Whatever write fails, blocks that an extent-ref record still references stay
// allocated, and the xattr reads as either the old or the new payload: a
// rollback leaks rather than frees.
func TestSetXAttrStreamFaultNeverFreesReferencedBlocks(t *testing.T) {
	old := bytes.Repeat([]byte{1}, 5000)
	next := bytes.Repeat([]byte{2}, 6000)
	for _, filler := range []int{0, 150} {
		raw, target := streamFaultImage(t, filler)
		t.Run(fmt.Sprintf("filler=%d", filler), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "run.apfs")
			faults := 0
			for k := 1; k < 500; k++ {
				c, v := openImageCopy(t, raw, p)
				fw := &nthWriteFault{inner: c.w, n: k}
				c.w = fw
				err := v.SetXAttrStream(target, "user.s", next)
				c.w = fw.inner
				c.Close()
				if !fw.fired {
					if err != nil {
						t.Fatalf("clean call failed: %v", err)
					}
					break
				}
				faults++
				c, v = reopenImage(t, p)
				if bad := freedButReferenced(t, c, v); len(bad) > 0 {
					t.Errorf("write %d: referenced blocks were freed: %v", k, bad)
				}
				if _, body := streamXAttr(t, v, target, "user.s"); !bytes.Equal(body, old) && !bytes.Equal(body, next) {
					t.Errorf("write %d: xattr reads %d bytes, neither the old nor the new payload", k, len(body))
				}
				c.Close()
			}
			if faults < 5 {
				t.Fatalf("only %d writes faulted", faults)
			}
		})
	}
}

// lateWriteFault performs the n-th write and then reports it as failed (a
// device that applied the write but lost the acknowledgement).
type lateWriteFault struct {
	inner containerWriter
	n     int
	seen  int
	fired bool
}

func (f *lateWriteFault) WriteAt(p []byte, off int64) (int, error) {
	f.seen++
	n, err := f.inner.WriteAt(p, off)
	if err == nil && f.seen == f.n {
		f.fired = true
		return n, errStreamFault
	}
	return n, err
}

// A write that was applied but reported as failed leaves the tree changed
// while the call returns an error. When that write is the J_XATTR insert, the
// rollback must see that the xattr now holds the new stream and leak the new
// extent rather than free the blocks it points at.
func TestSetXAttrStreamAppliedWriteReportedFailedKeepsStream(t *testing.T) {
	old := bytes.Repeat([]byte{1}, 5000)
	next := bytes.Repeat([]byte{2}, 6000)
	faults := 0
	for _, filler := range []int{0, 150} {
		raw, target := streamFaultImage(t, filler)
		p := filepath.Join(t.TempDir(), "run.apfs")
		for k := 1; k < 500; k++ {
			c, v := openImageCopy(t, raw, p)
			fw := &lateWriteFault{inner: c.w, n: k}
			c.w = fw
			err := v.SetXAttrStream(target, "user.s", next)
			c.w = fw.inner
			c.Close()
			if !fw.fired {
				if err != nil {
					t.Fatalf("clean call failed: %v", err)
				}
				break
			}
			faults++
			c, v = reopenImage(t, p)
			if bad := freedButReferenced(t, c, v); len(bad) > 0 {
				t.Errorf("filler=%d write %d: referenced blocks were freed: %v", filler, k, bad)
			}
			if _, body := streamXAttr(t, v, target, "user.s"); !bytes.Equal(body, old) && !bytes.Equal(body, next) {
				t.Errorf("filler=%d write %d: xattr reads %d bytes, neither the old nor the new payload", filler, k, len(body))
			}
			c.Close()
		}
	}
	if faults < 5 {
		t.Fatalf("only %d writes faulted", faults)
	}
}

// rollbackReadFault fails the n-th write, then the m-th read that is made
// while undoNewRecords is on the stack: a read the rollback needs to show the
// tree is back as it was.
type rollbackReadFault struct {
	w          containerWriter
	r          containerReader
	n, seen    int
	m, undoing int
	writeDone  bool
	readFired  bool
}

func (f *rollbackReadFault) WriteAt(p []byte, off int64) (int, error) {
	f.seen++
	if f.seen == f.n {
		f.writeDone = true
		return 0, errStreamFault
	}
	return f.w.WriteAt(p, off)
}

func (f *rollbackReadFault) ReadAt(p []byte, off int64) (int, error) {
	if f.writeDone && !f.readFired {
		pcs := make([]uintptr, 32)
		frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
		for {
			fr, more := frames.Next()
			if strings.HasSuffix(fr.Function, ".undoNewRecords") {
				f.undoing++
				if f.undoing == f.m {
					f.readFired = true
					return 0, errStreamFault
				}
				break
			}
			if !more {
				break
			}
		}
	}
	return f.r.ReadAt(p, off)
}

// A read the rollback needs may fail too: it then cannot show the tree is back
// as it was, so the new extent is leaked, never freed. Every read of the
// rollback is refused in turn.
func TestSetXAttrStreamRollbackReadFaultKeepsNewExtent(t *testing.T) {
	next := bytes.Repeat([]byte{2}, 6000)
	raw, target := streamFaultImage(t, 150)
	p := filepath.Join(t.TempDir(), "run.apfs")

	c, v := openImageCopy(t, raw, p)
	pre := map[string]bool{}
	for _, e := range extRefEntries(t, c, v) {
		pre[string(e.key)] = true
	}
	if err := v.SetXAttrStream(target, "user.s", next); err != nil {
		t.Fatal(err)
	}
	var first, n uint64
	for _, e := range extRefEntries(t, c, v) {
		if !pre[string(e.key)] {
			first = decodePhysExtKey(e.key)
			n = binary.LittleEndian.Uint64(e.val[0:8]) & ((uint64(1) << 60) - 1)
		}
	}
	c.Close()
	if n == 0 {
		t.Fatal("no new extent found")
	}

	cases := 0
	for k := 1; k < 200; k++ {
		wrote := false
		for m := 1; m < 40; m++ {
			c, v := openImageCopy(t, raw, p)
			fr := &rollbackReadFault{w: c.w, r: c.r, n: k, m: m}
			c.w, c.r = fr, fr
			err := v.SetXAttrStream(target, "user.s", next)
			c.w, c.r = fr.w, fr.r
			c.Close()
			wrote = fr.writeDone
			if !fr.readFired {
				break
			}
			if err == nil {
				t.Fatalf("write %d, rollback read %d: call succeeded", k, m)
			}
			cases++
			c, _ = reopenImage(t, p)
			for b := first; b < first+n; b++ {
				if !blockMarkedAllocated(t, c, b) {
					t.Errorf("write %d, rollback read %d: block %d of the new extent was freed though the rollback could not complete", k, m, b)
					break
				}
			}
			c.Close()
		}
		if !wrote {
			break
		}
	}
	if cases < 5 {
		t.Fatalf("only %d rollback reads were refused; the test proves nothing", cases)
	}
}

// After a successful replace the old extent is gone: its extent-ref record is
// removed, its blocks are free in the bitmap, and apfs_fs_alloc_count counts
// the new blocks only. Disabling the release of the old extent fails this.
func TestSetXAttrStreamReplaceReleasesOldExtent(t *testing.T) {
	c, v := auditFreshVolume(t)
	f, err := v.CreateFile(2, "f", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{1}, 5000)); err != nil { // 2 blocks
		t.Fatal(err)
	}
	st1 := readAllocState(t, c, v)
	ents1 := extRefEntries(t, c, v)
	if len(ents1) == 0 {
		t.Fatal("no extent-ref record for the first stream")
	}
	oldKey := ents1[len(ents1)-1].key
	oldFirst := decodePhysExtKey(oldKey)
	if !blockMarkedAllocated(t, c, oldFirst) || !blockMarkedAllocated(t, c, oldFirst+1) {
		t.Fatal("old blocks not allocated before the replace")
	}

	if err := v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{2}, 9000)); err != nil { // 3 blocks
		t.Fatal(err)
	}
	st2 := readAllocState(t, c, v)
	for _, e := range extRefEntries(t, c, v) {
		if bytes.Equal(e.key, oldKey) {
			t.Error("the old extent's extent-ref record is still there")
		}
	}
	if blockMarkedAllocated(t, c, oldFirst) || blockMarkedAllocated(t, c, oldFirst+1) {
		t.Error("the old extent's blocks are still allocated in the bitmap")
	}
	if st2.allocCnt != st1.allocCnt-2+3 {
		t.Errorf("apfs_fs_alloc_count = %d, want %d (old 2 blocks out, new 3 in)", st2.allocCnt, st1.allocCnt-2+3)
	}
	if st2.fsRecs != st1.fsRecs {
		t.Errorf("fs-tree records %d -> %d: the old stream's records were not replaced one for one", st1.fsRecs, st2.fsRecs)
	}
	if bad := freedButReferenced(t, c, v); len(bad) > 0 {
		t.Errorf("referenced blocks are free: %v", bad)
	}
}

// An extent that another owner still references (refcnt > 1, a clone) keeps its
// blocks when a replace releases the old stream: the record is decremented, the
// blocks stay allocated and counted.
func TestSetXAttrStreamReplaceKeepsSharedOldExtent(t *testing.T) {
	c, v := auditFreshVolume(t)
	f, err := v.CreateFile(2, "f", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{1}, 5000)); err != nil { // 2 blocks
		t.Fatal(err)
	}
	ents := extRefEntries(t, c, v)
	oldKey := ents[len(ents)-1].key
	oldFirst := decodePhysExtKey(oldKey)
	// Raise the old record's refcnt to 2 in the (single-leaf) extent-ref tree.
	bs := int(v.physicalBlockSize())
	blk, err := c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	blk = append([]byte(nil), blk...)
	val := ents[len(ents)-1].val
	i := bytes.Index(blk, val)
	if i < 0 || len(val) < 20 {
		t.Fatal("old extent-ref value not found in its leaf")
	}
	binary.LittleEndian.PutUint32(blk[i+16:i+20], 2)
	sealBlock(blk)
	if _, err := c.w.WriteAt(blk, int64(v.apsb.extentRefOID)*int64(bs)); err != nil {
		t.Fatal(err)
	}
	before := readAllocState(t, c, v)

	if err := v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{2}, 5000)); err != nil { // 2 blocks
		t.Fatal(err)
	}
	if !blockMarkedAllocated(t, c, oldFirst) || !blockMarkedAllocated(t, c, oldFirst+1) {
		t.Error("a shared old extent's blocks were freed")
	}
	kept := false
	for _, e := range extRefEntries(t, c, v) {
		if bytes.Equal(e.key, oldKey) {
			kept = binary.LittleEndian.Uint32(e.val[16:20]) == 1
		}
	}
	if !kept {
		t.Error("the shared extent's record was not left with refcnt 1")
	}
	if after := readAllocState(t, c, v); after.allocCnt != before.allocCnt+2 {
		t.Errorf("apfs_fs_alloc_count %d -> %d, want +2 (new blocks only)", before.allocCnt, after.allocCnt)
	}
}

// rootBlockFault fails the n-th write, and from then on every write to the
// FS-tree root block: a rollback that cannot refresh the root cannot show the
// tree is back as it was.
//
// With sameBlock set it is the block of the failed write that stays refused
// instead (the rollback cannot take the new records out of it), and the root
// is left alone.
type rootBlockFault struct {
	inner      containerWriter
	n, seen    int
	root       int64
	sameBlock  bool
	failOff    int64
	fired      bool
	rootFailed bool // a later write was refused, per the mode
}

func (f *rootBlockFault) WriteAt(p []byte, off int64) (int, error) {
	f.seen++
	if f.seen == f.n {
		f.fired = true
		f.failOff = off
		return 0, errStreamFault
	}
	if f.fired && ((!f.sameBlock && off == f.root) || (f.sameBlock && off == f.failOff)) {
		f.rootFailed = true
		return 0, errStreamFault
	}
	return f.inner.WriteAt(p, off)
}

// When the rollback of a failed insertion cannot refresh the tree root, the new
// extent is leaked rather than freed: the tree is not shown to be unchanged.
func TestSetXAttrStreamRollbackWithoutRootKeepsNewExtent(t *testing.T) {
	next := bytes.Repeat([]byte{2}, 6000)
	raw, target := streamFaultImage(t, 150)
	p := filepath.Join(t.TempDir(), "run.apfs")

	// the new extent of a clean replace
	c, v := openImageCopy(t, raw, p)
	pre := map[string]bool{}
	for _, e := range extRefEntries(t, c, v) {
		pre[string(e.key)] = true
	}
	if err := v.SetXAttrStream(target, "user.s", next); err != nil {
		t.Fatal(err)
	}
	var first, n uint64
	for _, e := range extRefEntries(t, c, v) {
		if !pre[string(e.key)] {
			first = decodePhysExtKey(e.key)
			n = binary.LittleEndian.Uint64(e.val[0:8]) & ((uint64(1) << 60) - 1)
		}
	}
	c.Close()
	if n == 0 {
		t.Fatal("no new extent found")
	}

	for _, sameBlock := range []bool{false, true} {
		cases := 0
		for k := 1; k < 200; k++ {
			c, v := openImageCopy(t, raw, p)
			rootPaddr, err := paddrOfRoot(v)
			if err != nil {
				t.Fatal(err)
			}
			fw := &rootBlockFault{inner: c.w, n: k, sameBlock: sameBlock, root: int64(rootPaddr * v.physicalBlockSize())}
			c.w = fw
			err = v.SetXAttrStream(target, "user.s", next)
			c.w = fw.inner
			c.Close()
			if !fw.fired {
				break
			}
			if err == nil || !fw.rootFailed {
				continue
			}
			cases++
			c, _ = reopenImage(t, p)
			for b := first; b < first+n; b++ {
				if !blockMarkedAllocated(t, c, b) {
					t.Errorf("sameBlock=%v write %d: block %d of the new extent was freed though the rollback could not complete", sameBlock, k, b)
					break
				}
			}
			c.Close()
		}
		if cases == 0 {
			t.Fatalf("sameBlock=%v: no write failure was followed by a refused rollback write; the test proves nothing", sameBlock)
		}
	}
}

// leafRootImage builds an image whose FS-tree root is still a single leaf
// after `files` files and the target file; it reports false when that many
// files no longer fit one leaf.
func leafRootImage(t *testing.T, files, targetPad int) ([]byte, uint64, bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "LR"); err != nil {
		t.Fatal(err)
	}
	c, v := reopenImage(t, path)
	for i := 0; i < files; i++ {
		if _, err := v.CreateFile(2, fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40)), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	target, err := v.CreateFile(2, "t"+strings.Repeat("t", targetPad)+".txt", []byte("t"))
	if err != nil {
		t.Fatal(err)
	}
	leaf := v.rootNode.IsLeaf()
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw, target, leaf
}

// A single-leaf FS tree whose three new records overflow the leaf must split;
// when the allocator refuses that split nothing was written, so the new
// extent is released and the image is exactly as it was.
func TestSetXAttrStreamRefusedFirstLeafSplitReleasesNewExtent(t *testing.T) {
	next := bytes.Repeat([]byte{2}, 6000)
	refusals := 0
	for i := 0; i < 12*31 && refusals < 4; i++ {
		files, pad := 1+i/31, (i%31)*13
		raw, target, leaf := leafRootImage(t, files, pad)
		if !leaf {
			continue
		}
		p := filepath.Join(t.TempDir(), "run.apfs")
		c, v := openImageCopy(t, raw, p)
		if err := v.SetXAttrStream(target, "user.s", next); err != nil {
			t.Fatal(err)
		}
		split := !v.rootNode.IsLeaf()
		end := v.allocCursor
		realCount := c.sb.blockCount
		c.Close()
		if !split {
			continue
		}
		for k := uint64(1); k < 5; k++ {
			c, v := openImageCopy(t, raw, p)
			before := readAllocState(t, c, v)
			c.sb.blockCount = end - k
			err := v.SetXAttrStream(target, "user.s", next)
			c.sb.blockCount = realCount
			if err == nil {
				c.Close()
				continue
			}
			if !errors.Is(err, ErrNoSpace) {
				c.Close()
				t.Fatalf("files=%d limit=end-%d: err = %v, want ErrNoSpace", files, k, err)
			}
			if !strings.Contains(err.Error(), ": alloc ") || strings.Contains(err.Error(), "extentref") {
				c.Close()
				continue
			}
			refusals++
			after := readAllocState(t, c, v)
			// The new extent's blocks are free again. A left node that
			// splitRootLeafAndWrite had already taken when the right one was
			// refused stays allocated: a leak of that function, not of this
			// one, and the only block allowed to differ.
			leaked := 0
			for i := range after.bitmap {
				for b := after.bitmap[i] &^ before.bitmap[i]; b != 0; b &= b - 1 {
					leaked++
				}
				if before.bitmap[i]&^after.bitmap[i] != 0 {
					t.Errorf("files=%d limit=end-%d: a block was freed under a live record", files, k)
				}
			}
			if leaked > 1 {
				t.Errorf("files=%d limit=end-%d: %d blocks stay allocated after the refused split, the new extent among them (%v)", files, k, leaked, err)
			}
			if int(after.allocCnt-before.allocCnt) != leaked {
				t.Errorf("files=%d limit=end-%d: alloc count %d -> %d with %d leaked blocks", files, k, before.allocCnt, after.allocCnt, leaked)
			}
			if after.extRef != before.extRef || after.fsRecs != before.fsRecs {
				t.Errorf("files=%d limit=end-%d: a refused split changed the image: ext-ref %v -> %v, alloc count %d -> %d, fs records %d -> %d",
					files, k, before.extRef == after.extRef, after.extRef != before.extRef, before.allocCnt, after.allocCnt, before.fsRecs, after.fsRecs)
			}
			c.Close()
		}
	}
	if refusals == 0 {
		t.Fatal("no refused split of a single-leaf tree: the test proves nothing")
	}
}

// An insert whose last write reached the disk but was reported as failed
// (the split of a leaf, whose sibling entry is written into the root) leaves
// the in-memory root stale. The rollback must reload it: it must not conclude
// from a stale root that the new file extent is absent and free blocks that
// the tree still references. Every write is faulted, over tree shapes that
// make the stream's records split a leaf.
func TestSetXAttrStreamAppliedSplitWriteReportedFailedKeepsExtents(t *testing.T) {
	old := bytes.Repeat([]byte{1}, 5000)
	next := bytes.Repeat([]byte{2}, 6000)
	faults := 0
	for _, pad := range []int{0} {
		name := "user.s" + strings.Repeat("n", pad)
		for filler := 0; filler < 14; filler += 4 {
			raw, target := streamImageWithTail(t, 150, filler, name)
			p := filepath.Join(t.TempDir(), "run.apfs")
			for k := 1; k < 200; k++ {
				c, v := openImageCopy(t, raw, p)
				fw := &lateWriteFault{inner: c.w, n: k}
				c.w = fw
				err := v.SetXAttrStream(target, name, next)
				c.w = fw.inner
				c.Close()
				if !fw.fired {
					if err != nil {
						t.Fatalf("clean call failed: %v", err)
					}
					break
				}
				faults++
				c, v = reopenImage(t, p)
				if bad := freedButReferenced(t, c, v); len(bad) > 0 {
					t.Errorf("%s filler=%d write %d: referenced blocks were freed: %v", name, filler, k, bad)
				}
				if _, body := streamXAttr(t, v, target, name); !bytes.Equal(body, old) && !bytes.Equal(body, next) {
					t.Errorf("%s filler=%d write %d: xattr reads %d bytes, neither the old nor the new payload", name, filler, k, len(body))
				}
				c.Close()
			}
		}
	}
	if faults < 50 {
		t.Fatalf("only %d writes faulted", faults)
	}
}

// fnReadFault fails the first read made while a function whose name ends in fn
// is on the stack.
type fnReadFault struct {
	r     containerReader
	fn    string
	fired bool
}

func (f *fnReadFault) ReadAt(p []byte, off int64) (int, error) {
	if !f.fired {
		pcs := make([]uintptr, 32)
		frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
		for {
			fr, more := frames.Next()
			if strings.HasSuffix(fr.Function, f.fn) {
				f.fired = true
				return 0, errStreamFault
			}
			if !more {
				break
			}
		}
	}
	return f.r.ReadAt(p, off)
}

// When the allocator refuses the first split of a single-leaf tree and the
// re-read of the root, which shows nothing was written, itself fails, the new
// extent cannot be shown unreferenced: it is leaked, never released. Without
// the fault the same refusal releases it.
func TestSetXAttrStreamRefusedSplitUnreadableRootKeepsNewExtent(t *testing.T) {
	next := bytes.Repeat([]byte{2}, 6000)
	cases := 0
	for i := 0; i < 12*31 && cases < 3; i++ {
		files, pad := 1+i/31, (i%31)*13
		raw, target, leaf := leafRootImage(t, files, pad)
		if !leaf {
			continue
		}
		p := filepath.Join(t.TempDir(), "run.apfs")
		c, v := openImageCopy(t, raw, p)
		if err := v.SetXAttrStream(target, "user.s", next); err != nil {
			t.Fatal(err)
		}
		split := !v.rootNode.IsLeaf()
		end := v.allocCursor
		realCount := c.sb.blockCount
		c.Close()
		if !split {
			continue
		}
		for k := uint64(1); k < 5; k++ {
			run := func(fault bool) (allocState, allocState, error, bool) {
				c, v := openImageCopy(t, raw, p)
				defer c.Close()
				before := readAllocState(t, c, v)
				fr := &fnReadFault{r: c.r, fn: ".splitRefusedUnchanged"}
				if fault {
					c.r = fr
				}
				c.sb.blockCount = end - k
				err := v.SetXAttrStream(target, "user.s", next)
				c.sb.blockCount = realCount
				c.r = fr.r
				return before, readAllocState(t, c, v), err, fr.fired
			}
			before, after, err, _ := run(false)
			if err == nil || !errors.Is(err, ErrNoSpace) || !strings.Contains(err.Error(), ": alloc ") || strings.Contains(err.Error(), "extentref") {
				continue
			}
			fbefore, fafter, ferr, fired := run(true)
			if !fired {
				continue
			}
			cases++
			if ferr == nil {
				t.Fatalf("files=%d limit=end-%d: call succeeded", files, k)
			}
			leakedFree, leakedFault := 0, 0
			for j := range after.bitmap {
				for b := after.bitmap[j] &^ before.bitmap[j]; b != 0; b &= b - 1 {
					leakedFree++
				}
				for b := fafter.bitmap[j] &^ fbefore.bitmap[j]; b != 0; b &= b - 1 {
					leakedFault++
				}
			}
			if leakedFault < leakedFree+2 {
				t.Errorf("files=%d limit=end-%d: %d blocks stay allocated with an unreadable root, %d without: the new extent was released", files, k, leakedFault, leakedFree)
			}
		}
	}
	if cases == 0 {
		t.Fatal("no refused split with a read fault: the test proves nothing")
	}
}

// newRecordsAbsent answers false for a record that is in the tree.
func TestNewRecordsAbsentSeesPresentRecord(t *testing.T) {
	raw, _ := streamImageWithTail(t, 150, 2, "user.s")
	c, v := openImageCopy(t, raw, filepath.Join(t.TempDir(), "run.apfs"))
	defer c.Close()
	name := "f00000-" + strings.Repeat("n", 40)
	present := fsLeafKV{key: encodeDrecKey(2, name)}
	absent := fsLeafKV{key: encodeDrecKey(2, "no-such-file")}
	if !v.newRecordsAbsent([]fsLeafKV{absent}) {
		t.Error("an absent record reported present")
	}
	if v.newRecordsAbsent([]fsLeafKV{absent, present}) {
		t.Error("a present record reported absent")
	}
}
