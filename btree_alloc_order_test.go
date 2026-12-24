package filesystem_apfs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A B-tree split allocates new nodes. A refused allocation, whichever node of
// the split it is, must leave the image byte for byte as it was and the free
// block count unchanged. The tree used to be written before the allocation of
// the node it needed (insertSiblingIntoParent), and the left block of a root
// split was lost when the right one was refused (splitRootLeafAndWrite).

func splitFixtureName(i int) string {
	return fmt.Sprintf("f%05d-%s", i, "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn")
}

func formatSplitImage(t *testing.T) (string, *Container, *Volume) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<26, "ST"); err != nil {
		t.Fatal(err)
	}
	c, v := reopenImage(t, path)
	return path, c, v
}

// findSplitFixture creates files one by one and returns the index of the first
// creation after which stop(level before, key count before, volume) holds.
func findSplitFixture(t *testing.T, stop func(lv uint16, nk uint32, v *Volume) bool) int {
	t.Helper()
	_, c, v := formatSplitImage(t)
	defer c.Close()
	for i := 0; i < 20000; i++ {
		lv, nk := v.rootNode.level, v.rootNode.nKeys
		if _, err := v.CreateFile(2, splitFixtureName(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
		if stop(lv, nk, v) {
			return i
		}
	}
	t.Fatal("no split fixture found")
	return 0
}

func fsRecordMap(t *testing.T, v *Volume) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	if err := v.traverseFSTree(func(k, val []byte) error {
		m[string(k)] = append([]byte(nil), val...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

func freeBlockCount(t *testing.T, c *Container) int {
	t.Helper()
	loc, err := c.locateChunkZero()
	if err != nil || loc == nil {
		t.Fatalf("locateChunkZero: %v", err)
	}
	n := 0
	for _, b := range loc.bitmap {
		for i := 0; i < 8; i++ {
			if b&(1<<i) == 0 {
				n++
			}
		}
	}
	return n
}

// insertTreeRecords puts recs into the FS tree the way CreateFile does, one at
// a time. before runs ahead of each insertion; its result is handed to after
// together with the insertion's error.
func insertTreeRecords(v *Volume, recs []fsLeafKV, each func(rec fsLeafKV, insert func() error) error) error {
	rootPaddr, err := paddrOfRoot(v)
	if err != nil {
		return err
	}
	leafXID := v.rootNode.hdr.xid
	if leafXID == 0 {
		leafXID = defaultFormatXID
	}
	bs := v.physicalBlockSize()
	if v.rootNode.IsLeaf() {
		existing, err := readAllLeafEntries(v.rootNode, v.rootInfo)
		if err != nil {
			return err
		}
		all := append(append([]fsLeafKV(nil), existing...), recs...)
		if leafFitsCheck(all, int(bs), true) {
			return errors.New("fixture: the records fit the root leaf")
		}
		return each(recs[0], func() error { return v.splitRootLeafAndWrite(all, rootPaddr, leafXID) })
	}
	for _, rec := range recs {
		rec := rec
		if err := each(rec, func() error {
			leafPaddr, leafOID, _, err := v.descendToLeafForKey(rec.key)
			if err != nil {
				return err
			}
			return v.modifyLeafAtPaddrAndInsert(leafPaddr, leafOID, leafXID, []fsLeafKV{rec}, rootPaddr)
		}); err != nil {
			return err
		}
	}
	return nil
}

func sweepSplitRefusals(t *testing.T, n int, wantCascade bool) {
	t.Helper()
	path, c, v := formatSplitImage(t)
	for i := 0; i < n; i++ {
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
	work := filepath.Join(t.TempDir(), "work.apfs")

	// The records the next CreateFile adds.
	c, v = openImageCopy(t, raw, work)
	before := fsRecordMap(t, v)
	if _, err := v.CreateFile(2, splitFixtureName(n), []byte("x")); err != nil {
		t.Fatal(err)
	}
	var recs []fsLeafKV
	for k, val := range fsRecordMap(t, v) {
		if _, ok := before[k]; !ok {
			recs = append(recs, fsLeafKV{key: []byte(k), val: val})
		}
	}
	sort.Slice(recs, func(i, j int) bool { return bytes.Compare(recs[i].key, recs[j].key) < 0 })
	c.Close()
	if len(recs) == 0 {
		t.Fatal("the creation added no record")
	}

	// A dry run: the tree-node blocks the insertion takes.
	c, v = openImageCopy(t, raw, work)
	pre := readAllocState(t, c, v)
	keys0, lv0 := v.rootNode.nKeys, v.rootNode.level
	if err := insertTreeRecords(v, recs, func(_ fsLeafKV, ins func() error) error { return ins() }); err != nil {
		t.Fatal(err)
	}
	if wantCascade && (v.rootNode.level != lv0 || v.rootNode.nKeys <= keys0) {
		t.Fatalf("fixture no longer cascades to the root (level %d->%d, keys %d->%d)", lv0, v.rootNode.level, keys0, v.rootNode.nKeys)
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
	// root split: left + right leaf; cascade: right leaf + right internal node
	if len(nodeBlocks) < 2 {
		t.Fatalf("the insertion took %d tree blocks, want >= 2", len(nodeBlocks))
	}
	limit := nodeBlocks[len(nodeBlocks)-1] + 1

	refused := 0
	for m := 0; m < len(nodeBlocks); m++ {
		t.Run(fmt.Sprintf("free=%d-of-%d", m, len(nodeBlocks)), func(t *testing.T) {
			c, v := openImageCopy(t, raw, work)
			defer c.Close()
			// the first m blocks stay free; every other block is taken
			for _, b := range nodeBlocks[m:] {
				if err := c.markBlocksAllocated(b, 1); err != nil {
					t.Fatal(err)
				}
			}
			c.sb.blockCount = limit
			err := insertTreeRecords(v, recs, func(_ fsLeafKV, ins func() error) error {
				img, err := os.ReadFile(work)
				if err != nil {
					t.Fatal(err)
				}
				st, free := readAllocState(t, c, v), freeBlockCount(t, c)
				if err := ins(); err != nil {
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
					return err
				}
				return nil
			})
			c.sb.blockCount = realCount
			if err == nil {
				t.Fatal("the insertion was not refused")
			}
			if !errors.Is(err, ErrNoSpace) {
				t.Fatalf("err = %v, want ErrNoSpace", err)
			}
			refused++
			// With room again the same insertion works on the same volume.
			c.sb.blockCount = realCount
			if err := insertTreeRecords(v, recs, func(_ fsLeafKV, ins func() error) error { return ins() }); err != nil {
				t.Fatalf("retry after the refusal: %v", err)
			}
		})
	}
	if refused != len(nodeBlocks) {
		t.Fatalf("refused %d of %d budgets", refused, len(nodeBlocks))
	}
	if !wantCascade {
		return
	}
	// A write that fails anywhere in the insertion (the left half of the split
	// inner node included) must come back as an error, never be swallowed.
	failed := 0
	for k := 1; k < 500; k++ {
		c, v := openImageCopy(t, raw, work)
		fw := &failNthWriter{inner: c.w, failAt: k}
		c.w = fw
		err := insertTreeRecords(v, recs, func(_ fsLeafKV, ins func() error) error { return ins() })
		fired := fw.fired
		c.w = fw.inner
		c.Close()
		if !fired {
			break
		}
		failed++
		if err == nil {
			t.Fatalf("write #%d failed but the insertion reported success", k)
		}
		// The error must be the write's own, not a later consequence of it.
		if !strings.Contains(err.Error(), "injected write failure") {
			t.Fatalf("write #%d failed but the insertion returned another error: %v", k, err)
		}
	}
	if failed < 3 {
		t.Fatalf("only %d writes were failed, want the whole cascade", failed)
	}
}

// The first split of the root leaf: a refusal of the right leaf must release the
// left one.
func TestRootLeafSplitRefusalLeavesImageUnchanged(t *testing.T) {
	n := findSplitFixture(t, func(lv uint16, _ uint32, v *Volume) bool { return lv == 0 && v.rootNode.level == 1 })
	sweepSplitRefusals(t, n, false)
}

// A leaf split whose parent splits too (the root above it takes one more
// child): a refusal of any node of the cascade leaves the image as it was.
func TestInternalSplitRefusalLeavesImageUnchanged(t *testing.T) {
	n := findSplitFixture(t, func(lv uint16, nk uint32, v *Volume) bool {
		return lv == 2 && v.rootNode.level == 2 && v.rootNode.nKeys > nk
	})
	sweepSplitRefusals(t, n, true)
}
