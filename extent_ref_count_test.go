package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// walkExtentRefTree walks the extent-ref (block-ref) tree under paddr and
// returns the number of leaf records and of nodes actually present.
func walkExtentRefTree(v *Volume, paddr uint64) (keys, nodes uint64, err error) {
	raw, err := v.c.readBlock(paddr)
	if err != nil {
		return 0, 0, err
	}
	n, err := readBTreeNode(raw)
	if err != nil {
		return 0, 0, err
	}
	if n.IsLeaf() {
		return uint64(n.nKeys), 1, nil
	}
	ents, err := readExtentRefInternalEntries(n, raw)
	if err != nil {
		return 0, 0, err
	}
	nodes = 1
	for _, e := range ents {
		k, c, err := walkExtentRefTree(v, e.childPaddr)
		if err != nil {
			return 0, 0, err
		}
		keys += k
		nodes += c
	}
	return keys, nodes, nil
}

// checkExtentRefCounts compares the extent-ref root's btree_info_t
// bt_key_count / bt_node_count (Apple File System Reference, B-Trees
// chapter) with what a walk of the tree finds, the check fsck_apfs makes.
func checkExtentRefCounts(v *Volume) error {
	raw, err := v.c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		return err
	}
	info, err := readRootBTreeInfo(raw)
	if err != nil {
		return err
	}
	keys, nodes, err := walkExtentRefTree(v, v.apsb.extentRefOID)
	if err != nil {
		return err
	}
	if info.keyCount != keys || info.nodeCount != nodes {
		return fmt.Errorf("extent-ref tree: bt_key_count %d bt_node_count %d, tree holds %d keys in %d nodes",
			info.keyCount, info.nodeCount, keys, nodes)
	}
	return nil
}

// TestExtentRefCountsMatchTreeAfterEveryOperation is the regression for
// issue 74 (fsck_apfs: "bt_key_count 151, tree holds 112"): after every
// CreateFile of a sequence that promotes the extent-ref tree, and after
// deletions, the root's counters must equal a walk of the tree.
func TestExtentRefCountsMatchTreeAfterEveryOperation(t *testing.T) {
	runExtentRefCountsMatch(t, 152, 0, 40)
}

// TestExtentRefCountsMatchTreeAfterMiddleDeletes deletes files from the
// middle of the tree, so no removal changes a leaf's first key and the root
// is not rewritten by the writer itself: only the counter refresh in
// extentRefModifyLeafMultiLevel keeps bt_key_count right.
func TestExtentRefCountsMatchTreeAfterMiddleDeletes(t *testing.T) {
	runExtentRefCountsMatch(t, 135, 100, 10)
}

// TestExtentRefCountsMatchTreeLevel2 is the same check on a level-2 tree
// (reached by lowering the level-1 root cap, as the level-2 promotion
// test does).
func TestExtentRefCountsMatchTreeLevel2(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping in -short: creates ~700 files")
	}
	prev := extentRefInternalCapEntries
	extentRefInternalCapEntries = 4
	defer func() { extentRefInternalCapEntries = prev }()
	runExtentRefCountsMatch(t, 700, 0, 100)
}

// promotedExtRefVolume returns a volume whose extent-ref tree has been
// promoted to two levels (150 files), plus the root's first child paddr.
func promotedExtRefVolume(t *testing.T) (*Volume, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "extref.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 64<<20, "ExtRefErr"); err != nil {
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
	for i := 0; i < 150; i++ {
		name := fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40))
		if _, err := v.CreateFile(2, name, []byte("x")); err != nil {
			t.Fatalf("CreateFile %d: %v", i, err)
		}
	}
	raw, err := v.c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	n, err := readBTreeNode(raw)
	if err != nil || n.IsLeaf() {
		t.Fatalf("extent-ref tree not promoted: %v", err)
	}
	ents, err := readExtentRefInternalEntries(n, raw)
	if err != nil || len(ents) == 0 {
		t.Fatalf("root entries: %v", err)
	}
	if err := v.refreshExtentRefRootCounts(); err != nil {
		t.Fatalf("clean refresh: %v", err)
	}
	return v, ents[0].childPaddr
}

// patchBlock rewrites one block on disk after fn edits it; seal re-computes
// the Fletcher-64 checksum so the damage is structural, not a bad checksum.
func patchBlock(t *testing.T, v *Volume, paddr uint64, seal bool, fn func(raw []byte)) {
	t.Helper()
	raw, err := v.c.readBlock(paddr)
	if err != nil {
		t.Fatal(err)
	}
	fn(raw)
	if seal {
		sealBlock(raw)
	}
	if _, err := v.c.w.WriteAt(raw, int64(paddr)*int64(v.physicalBlockSize())); err != nil {
		t.Fatal(err)
	}
}

type failingWriteAt struct{ containerWriter }

func (failingWriteAt) WriteAt([]byte, int64) (int, error) {
	return 0, fmt.Errorf("injected write failure")
}

// TestRefreshExtentRefRootCountsErrors drives every refusal of the counter
// refresh and of its tree walk: a broken tree must surface an error, never a
// silently wrong bt_key_count.
func TestRefreshExtentRefRootCountsErrors(t *testing.T) {
	hdr := objPhysSize
	cases := []struct {
		name string
		want string
		run  func(t *testing.T, v *Volume, child uint64)
	}{
		{"write failure", "write root", func(t *testing.T, v *Volume, _ uint64) {
			v.c.w = failingWriteAt{v.c.w}
		}},
		{"root bad checksum", "read root", func(t *testing.T, v *Volume, _ uint64) {
			patchBlock(t, v, v.apsb.extentRefOID, false, func(raw []byte) { raw[objPhysSize+40] ^= 0xFF })
		}},
		{"child bad checksum", "walk", func(t *testing.T, v *Volume, child uint64) {
			patchBlock(t, v, child, false, func(raw []byte) { raw[len(raw)-100] ^= 0xFF })
		}},
		{"child unparseable", "walk", func(t *testing.T, v *Volume, child uint64) {
			patchBlock(t, v, child, true, func(raw []byte) {
				binary.LittleEndian.PutUint32(raw[hdr+4:hdr+8], 0x7FFFFFFF) // nkeys
			})
		}},
		{"root toc corrupt", "walk", func(t *testing.T, v *Volume, _ uint64) {
			patchBlock(t, v, v.apsb.extentRefOID, true, func(raw []byte) {
				n, err := readBTreeNode(raw)
				if err != nil {
					t.Fatal(err)
				}
				toc := hdr + btreeNodeHeaderSize + int(n.tableSpace.off)
				binary.LittleEndian.PutUint16(raw[toc+4:toc+6], 0xFFFF) // value offset
			})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, child := promotedExtRefVolume(t)
			tc.run(t, v, child)
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("refresh panicked instead of refusing: %v", r)
				}
			}()
			err := v.refreshExtentRefRootCounts()
			if err == nil {
				t.Fatal("refresh succeeded on a broken tree")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q lacks %q", err, tc.want)
			}
		})
	}
}

// TestExtentRefWalkRefusesHostileTrees feeds the counter walk trees an image
// could carry: a root entry pointing back at the root (unbounded recursion,
// an unrecoverable stack overflow without the level check), a child of the
// wrong level, a root claiming an absurd level, a leaf flag that disagrees
// with the level, and more nodes than the container has blocks.
func TestExtentRefWalkRefusesHostileTrees(t *testing.T) {
	hdr := objPhysSize
	cases := []struct {
		name string
		want string
		run  func(t *testing.T, v *Volume, child uint64)
	}{
		{"self loop", "level", func(t *testing.T, v *Volume, child uint64) {
			root := v.apsb.extentRefOID
			patchBlock(t, v, root, true, func(raw []byte) {
				var old, repl [8]byte
				binary.LittleEndian.PutUint64(old[:], child)
				binary.LittleEndian.PutUint64(repl[:], root)
				i := bytes.Index(raw[hdr:], old[:])
				if i < 0 {
					t.Fatal("child pointer not found in root")
				}
				copy(raw[hdr+i:], repl[:])
			})
		}},
		{"child level wrong", "level", func(t *testing.T, v *Volume, child uint64) {
			patchBlock(t, v, child, true, func(raw []byte) {
				binary.LittleEndian.PutUint16(raw[hdr+2:hdr+4], 5)
			})
		}},
		{"root level absurd", "exceeds", func(t *testing.T, v *Volume, _ uint64) {
			patchBlock(t, v, v.apsb.extentRefOID, true, func(raw []byte) {
				binary.LittleEndian.PutUint16(raw[hdr+2:hdr+4], 60000)
			})
		}},
		{"leaf flag disagrees", "leaf flag", func(t *testing.T, v *Volume, child uint64) {
			patchBlock(t, v, child, true, func(raw []byte) {
				flags := binary.LittleEndian.Uint16(raw[hdr : hdr+2])
				binary.LittleEndian.PutUint16(raw[hdr:hdr+2], flags&^btnFlagLeaf)
			})
		}},
		{"more nodes than blocks", "blocks", func(t *testing.T, v *Volume, _ uint64) {
			v.c.sb.blockCount = 2
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, child := promotedExtRefVolume(t)
			tc.run(t, v, child)
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("walk panicked instead of refusing: %v", r)
				}
			}()
			_, _, err := v.countExtentRefTree(v.apsb.extentRefOID)
			if err == nil {
				t.Fatal("hostile tree was counted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q lacks %q", err, tc.want)
			}
			if tc.name == "self loop" {
				// the writer path the reviewer crashed: CreateFile must
				// come back with an error, not overflow the stack.
				if _, err := v.CreateFile(2, "after-loop", []byte("x")); err == nil {
					t.Fatal("CreateFile succeeded on a self-looping extent-ref tree")
				}
			}
		})
	}
}

// TestCountExtentRefTreeRefusesUnparseableNode asserts the walk's parse
// refusal as an assertion: a node that readBTreeNode rejects must come back
// as an error, not be dereferenced (a recovered panic is reported as a
// failure here).
func TestCountExtentRefTreeRefusesUnparseableNode(t *testing.T) {
	v, child := promotedExtRefVolume(t)
	patchBlock(t, v, child, true, func(raw []byte) {
		binary.LittleEndian.PutUint32(raw[objPhysSize+4:objPhysSize+8], 0x7FFFFFFF) // nkeys
	})
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("walk dereferenced an unparseable node: %v", r)
		}
	}()
	keys, nodes, err := v.countExtentRefTree(child)
	if err == nil {
		t.Fatalf("unparseable node counted as %d keys in %d nodes", keys, nodes)
	}
}

// TestExtentRefWritersReturnTheirOwnError pins the wrappers: a failure of the
// append / modify body must be returned, not masked by the counter refresh
// that follows (which succeeds on this healthy tree).
func TestExtentRefWritersReturnTheirOwnError(t *testing.T) {
	v, _ := promotedExtRefVolume(t)
	raw, err := v.c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	n, err := readBTreeNode(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("append", func(t *testing.T) {
		deep := *n
		deep.level = 4 // beyond the supported depth
		if err := v.extentRefAppendMultiLevel(raw, &deep, 1<<40, 1, 99); err == nil {
			t.Fatal("append beyond level 3 returned nil")
		}
	})
	t.Run("modify", func(t *testing.T) {
		sentinel := fmt.Errorf("modify refused")
		err := v.extentRefModifyLeafMultiLevel(raw, n, 1<<40, func(kvs []fsLeafKV) ([]fsLeafKV, error) {
			return nil, sentinel
		})
		if err == nil {
			t.Fatal("modify with a failing callback returned nil")
		}
	})
}

func runExtentRefCountsMatch(t *testing.T, nCreate, delFrom, nDelete int) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "extref.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 64<<20, "ExtRefCount"); err != nil {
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
	var names []string
	for i := 0; i < nCreate; i++ {
		name := fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40))
		if _, err := v.CreateFile(2, name, []byte("x")); err != nil {
			t.Fatalf("CreateFile %d: %v", i, err)
		}
		names = append(names, name)
		if err := checkExtentRefCounts(v); err != nil {
			t.Fatalf("after CreateFile %d: %v", i, err)
		}
	}
	for i, name := range names[delFrom : delFrom+nDelete] {
		if err := v.DeleteFile(2, name); err != nil {
			t.Fatalf("DeleteFile %d: %v", i, err)
		}
		if err := checkExtentRefCounts(v); err != nil {
			t.Fatalf("after DeleteFile %d: %v", i, err)
		}
	}
}
