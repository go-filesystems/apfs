package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The root promotions take two tree nodes one after the other and write
// blocks between and after the allocations. A refused allocation, whichever
// node it is, must leave the image byte for byte as it was, with the free
// block count unchanged, and the same operation must then succeed once there
// is room. This covers the FS-tree root promotion (refreshRoot, promoteRoot)
// and the volume-OMAP promotions and splits (single leaf to two levels, level
// 1 to 2, level 2 to 3, and the level-1 internal split under a level-2 root).

// omapShape is the level and the key count of the volume OMAP root.
type omapShape struct {
	level uint16
	nKeys uint32
}

func volumeOMAPShape(t *testing.T, c *Container, v *Volume) omapShape {
	t.Helper()
	raw, err := c.readBlock(v.volOmap.treeOID)
	if err != nil {
		t.Fatal(err)
	}
	n, err := readBTreeNode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return omapShape{level: n.level, nKeys: n.nKeys}
}

// omapFixtureOID is the oid of the i-th synthetic mapping. They ascend, and
// they sit far above every oid the format and the driver hand out.
func omapFixtureOID(i int) uint64 { return 1<<40 + uint64(i) }

// buildOMAPFixture inserts synthetic mappings one by one into the volume OMAP
// until the insertion of the next one satisfies stop(shape before, shape
// after). It returns the image holding every mapping before that one, and the
// index of that insertion.
func buildOMAPFixture(t *testing.T, stop func(before, after omapShape) bool) ([]byte, int) {
	t.Helper()
	n := -1
	{
		_, c, v := formatSplitImage(t)
		for i := 0; i < 30000; i++ {
			before := volumeOMAPShape(t, c, v)
			if err := v.upsertVolumeOMAPEntry(omapFixtureOID(i), 1, 7); err != nil {
				t.Fatalf("insert %d: %v", i, err)
			}
			if stop(before, volumeOMAPShape(t, c, v)) {
				n = i
				break
			}
		}
		c.Close()
	}
	if n < 0 {
		t.Fatal("no OMAP fixture found")
	}
	path, c, v := formatSplitImage(t)
	for i := 0; i < n; i++ {
		if err := v.upsertVolumeOMAPEntry(omapFixtureOID(i), 1, 7); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw, n
}

// sweepOperationRefusals runs op on copies of raw with the tree nodes it takes
// refused one after the other (the first m blocks free, every later one
// taken), and asserts that each refusal leaves the image as it was.
func sweepOperationRefusals(t *testing.T, raw []byte, minBlocks int, op func(c *Container, v *Volume) error) {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work.apfs")

	c, v := openImageCopy(t, raw, work)
	pre := readAllocState(t, c, v)
	if err := op(c, v); err != nil {
		t.Fatalf("dry run: %v", err)
	}
	post := readAllocState(t, c, v)
	realCount := c.sb.blockCount
	var nodeBlocks []uint64
	for b := uint64(0); b < realCount && b/8 < uint64(len(post.bitmap)); b++ {
		was := pre.bitmap[b/8]&(1<<(b%8)) != 0
		is := post.bitmap[b/8]&(1<<(b%8)) != 0
		if is && !was {
			nodeBlocks = append(nodeBlocks, b)
		}
	}
	c.Close()
	if len(nodeBlocks) < minBlocks {
		t.Fatalf("the operation took %d tree blocks, want >= %d", len(nodeBlocks), minBlocks)
	}
	limit := nodeBlocks[len(nodeBlocks)-1] + 1

	for m := 0; m < len(nodeBlocks); m++ {
		t.Run(fmt.Sprintf("free=%d-of-%d", m, len(nodeBlocks)), func(t *testing.T) {
			c, v := openImageCopy(t, raw, work)
			defer c.Close()
			for _, b := range nodeBlocks[m:] {
				if err := c.markBlocksAllocated(b, 1); err != nil {
					t.Fatal(err)
				}
			}
			c.sb.blockCount = limit
			img, err := os.ReadFile(work)
			if err != nil {
				t.Fatal(err)
			}
			st, free := readAllocState(t, c, v), freeBlockCount(t, c)
			err = op(c, v)
			if err == nil {
				t.Fatal("the operation was not refused")
			}
			if !errors.Is(err, ErrNoSpace) {
				t.Fatalf("err = %v, want ErrNoSpace", err)
			}
			after, rerr := os.ReadFile(work)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if !sameImageExceptFreeBlocks(img, after, st.bitmap, uint64(c.sb.blockSize), limit) {
				t.Errorf("the image changed although the allocation was refused: %v", err)
			}
			if got := freeBlockCount(t, c); got != free {
				t.Errorf("free blocks %d -> %d after a refusal", free, got)
			}
			now := readAllocState(t, c, v)
			if now.allocCnt != st.allocCnt || !bytes.Equal(now.bitmap, st.bitmap) {
				t.Errorf("allocation accounting changed after a refusal (count %d -> %d)", st.allocCnt, now.allocCnt)
			}
			// With room again the same operation works on the same volume.
			c.sb.blockCount = realCount
			if err := op(c, v); err != nil {
				t.Fatalf("retry after the refusal: %v", err)
			}
		})
	}
}

func sweepOMAPRefusals(t *testing.T, stop func(before, after omapShape) bool) {
	t.Helper()
	raw, n := buildOMAPFixture(t, stop)
	sweepOperationRefusals(t, raw, 2, func(c *Container, v *Volume) error {
		return v.upsertVolumeOMAPEntry(omapFixtureOID(n), 1, 7)
	})
}

func lowerOMAPRootCap(t *testing.T, n int) {
	t.Helper()
	prev := omapInternalRootCap
	omapInternalRootCap = n
	t.Cleanup(func() { omapInternalRootCap = prev })
}

// A single-leaf volume OMAP that outgrows its block becomes a two-level tree:
// two new leaves, then the index. Refusing the right leaf must release the left.
func TestOMAPTwoLevelPromotionRefusalLeavesImageUnchanged(t *testing.T) {
	sweepOMAPRefusals(t, func(b, a omapShape) bool { return b.level == 0 && a.level == 1 })
}

// A level-1 root that outgrows its capacity becomes a level-2 root. The leaf
// split that triggers it has already written both leaves when the promotion
// takes its two nodes, so a refusal there used to leave written blocks behind.
func TestOMAPLevel2PromotionRefusalLeavesImageUnchanged(t *testing.T) {
	lowerOMAPRootCap(t, 3)
	sweepOMAPRefusals(t, func(b, a omapShape) bool { return b.level == 1 && a.level == 2 })
}

// A level-2 root that outgrows its capacity becomes a level-3 root, after the
// level-1 internal node under it was split and both halves were written.
func TestOMAPLevel3PromotionRefusalLeavesImageUnchanged(t *testing.T) {
	lowerOMAPRootCap(t, 2)
	sweepOMAPRefusals(t, func(b, a omapShape) bool { return b.level == 2 && a.level == 3 })
}

// A level-1 internal node of a level-2 OMAP that outgrows its capacity is
// split, and the level-2 root gains an index entry.
func TestOMAPLevel1SplitUnderLevel2RefusalLeavesImageUnchanged(t *testing.T) {
	lowerOMAPRootCap(t, 3)
	sweepOMAPRefusals(t, func(b, a omapShape) bool {
		return b.level == 2 && a.level == 2 && a.nKeys > b.nKeys
	})
}

// refreshRoot promotes the FS-tree root through promoteRoot when the root's
// rebuilt index no longer fits its block. Real workloads reach that branch only
// at the capacity edge, so the test calls promoteRoot on a level-1 root: two new
// internal nodes, two OMAP entries, then the new root. A refusal of the second
// node must release the first.
func TestPromoteRootRefusalLeavesImageUnchanged(t *testing.T) {
	n := findSplitFixture(t, func(lv uint16, _ uint32, v *Volume) bool { return lv == 0 && v.rootNode.level == 1 })
	path, c, v := formatSplitImage(t)
	for i := 0; i <= n; i++ {
		if _, err := v.CreateFile(2, splitFixtureName(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sweepOperationRefusals(t, raw, 2, func(c *Container, v *Volume) error {
		if v.rootNode.level != 1 {
			return fmt.Errorf("fixture: root level %d, want 1", v.rootNode.level)
		}
		rootPaddr, err := paddrOfRoot(v)
		if err != nil {
			return err
		}
		entries, err := readAllLeafEntries(v.rootNode, v.rootInfo)
		if err != nil {
			return err
		}
		return v.promoteRoot(entries, rootPaddr, v.rootNode.hdr.xid, v.rootNode.level)
	})
}

// The FS-tree root outgrows its block while a leaf splits under it: the split
// cascade promotes the root (promoteRoot reached from the leaf split).
func TestFSTreeRootPromotionRefusalLeavesImageUnchanged(t *testing.T) {
	n := findSplitFixture(t, func(lv uint16, _ uint32, v *Volume) bool {
		return lv == 1 && v.rootNode.level == 2
	})
	sweepSplitRefusals(t, n, false)
}

// failNthWrite fails the nth write that starts at off, after passing the
// earlier ones through.
type failNthWrite struct {
	w     containerWriter
	off   int64
	nth   int
	count int
	off2  bool
}

var errInjectedWrite = errors.New("injected write fault")

func (f *failNthWrite) WriteAt(p []byte, off int64) (int, error) {
	if !f.off2 && off == f.off {
		f.count++
		if f.count == f.nth {
			return 0, errInjectedWrite
		}
	}
	return f.w.WriteAt(p, off)
}

// refreshRoot first prunes the subtrees whose leaves are all empty, rewriting
// the root in place, and only then rebuilds and rewrites the root index. A
// failure of that last write, after the prune has written, must leave the image
// as it was: the pruned root rolls back with everything else. Without the undo
// journal around refreshRoot the pruned root stays.
func TestRefreshRootFailureAfterPruneLeavesImageUnchanged(t *testing.T) {
	n := findSplitFixture(t, func(lv uint16, _ uint32, v *Volume) bool { return lv == 0 && v.rootNode.level == 1 })
	path, c, v := formatSplitImage(t)
	for i := 0; i <= n; i++ {
		if _, err := v.CreateFile(2, splitFixtureName(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Empty the first leaf of the level-1 root: zero its key count and reseal.
	work := filepath.Join(t.TempDir(), "work.apfs")
	c, v = openImageCopy(t, raw, work)
	bs := uint64(v.physicalBlockSize())
	rootPaddr, err := paddrOfRoot(v)
	if err != nil {
		t.Fatal(err)
	}
	if v.rootNode.level != 1 || v.rootNode.nKeys < 2 {
		t.Fatalf("fixture: root level %d with %d keys, want level 1 with >= 2", v.rootNode.level, v.rootNode.nKeys)
	}
	r, err := newNodeReader(v.rootNode, v.rootInfo)
	if err != nil {
		t.Fatal(err)
	}
	val, err := r.valueAt(0)
	if err != nil {
		t.Fatal(err)
	}
	leafPaddr, err := c.omapLookup(v.volOmap, binary.LittleEndian.Uint64(val[0:8]), v.xidLimit)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	leaf := raw[leafPaddr*bs : (leafPaddr+1)*bs]
	binary.LittleEndian.PutUint32(leaf[objPhysSize+4:objPhysSize+8], 0)
	sealBlock(leaf)

	c, v = openImageCopy(t, raw, work)
	defer c.Close()
	st, free := readAllocState(t, c, v), freeBlockCount(t, c)
	img, err := os.ReadFile(work)
	if err != nil {
		t.Fatal(err)
	}
	level, keys := v.rootNode.level, v.rootNode.nKeys

	// The prune writes the root first, the rebuild writes it second.
	fault := &failNthWrite{w: c.w, off: int64(rootPaddr * bs), nth: 2}
	c.w = fault
	err = v.refreshRoot(rootPaddr)
	if !errors.Is(err, errInjectedWrite) {
		t.Fatalf("err = %v, want the injected fault", err)
	}
	// The prune wrote the root, then the rebuild's write failed (any later
	// writes are the journal putting pre-images back).
	if fault.count < 2 {
		t.Fatalf("the root was written %d times, want >= 2 (prune, then rebuild)", fault.count)
	}
	after, err := os.ReadFile(work)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(img, after) {
		t.Errorf("the image changed after a failed refreshRoot: the pruned root was not rolled back")
	}
	if got := freeBlockCount(t, c); got != free {
		t.Errorf("free blocks %d -> %d", free, got)
	}
	now := readAllocState(t, c, v)
	if now.allocCnt != st.allocCnt || !bytes.Equal(now.bitmap, st.bitmap) {
		t.Errorf("allocation accounting changed (count %d -> %d)", st.allocCnt, now.allocCnt)
	}
	if v.rootNode.level != level || v.rootNode.nKeys != keys {
		t.Errorf("in-memory root %d/%d -> %d/%d", level, keys, v.rootNode.level, v.rootNode.nKeys)
	}

	// Without the fault the same call succeeds.
	fault.off2 = true
	if err := v.refreshRoot(rootPaddr); err != nil {
		t.Fatalf("retry: %v", err)
	}
}
