package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// removeExtentRefRecord on a multi-level extent-ref tree reports whether the
// block may be freed: a record with refcnt 1 is removed (freed), one with
// refcnt 2 is decremented and kept (not freed).
func TestAuditRemoveExtentRefRecordMultiLevel(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping in -short: creates many files")
	}
	prev := extentRefInternalCapEntries
	extentRefInternalCapEntries = 4
	defer func() { extentRefInternalCapEntries = prev }()

	path := filepath.Join(t.TempDir(), "ml.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<26, "ML"); err != nil {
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
	oids := map[int]uint64{}
	for i := 0; i < 700; i++ {
		oid, err := v.CreateFile(2, fmt.Sprintf("f_%04d.bin", i), []byte{byte('A' + i%26)})
		if err != nil {
			t.Fatalf("CreateFile %d: %v", i, err)
		}
		oids[i] = oid
	}
	raw, err := c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	root, err := readBTreeNode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if root.IsLeaf() {
		t.Fatal("setup did not build a multi-level extent-ref tree")
	}

	physOf := func(oid uint64) uint64 {
		var phys uint64
		if err := v.traverseFSTree(func(k, val []byte) error {
			if id, typ, jerr := jKeyHeader(k); jerr == nil && typ == jTypeFileExt && id == oid {
				if ext, ok := decodeFileExtent(k, val); ok {
					phys = ext.physBlock
				}
			}
			return nil
		}); err != nil || phys == 0 {
			t.Fatalf("extent of %d not found: %v", oid, err)
		}
		return phys
	}
	hasRecord := func(oid uint64, refcnt int32) bool {
		img, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(img, encodePhysExtValue(1, oid, refcnt))
	}

	// refcnt 1: removed, block freed.
	a, b := oids[300], oids[500]
	pa := physOf(a)
	freed, err := v.removeExtentRefRecord(pa)
	if err != nil || !freed {
		t.Fatalf("refcnt 1: freed=%v err=%v, want freed", freed, err)
	}

	// refcnt 2: patched in every block that holds the record, then released
	// once: kept with refcnt 1 and not freed.
	pb := physOf(b)
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pat := encodePhysExtValue(1, b, 1)
	bs := int(v.physicalBlockSize())
	patched := 0
	for off := 0; ; {
		i := bytes.Index(img[off:], pat)
		if i < 0 {
			break
		}
		i += off
		blk := img[i/bs*bs : i/bs*bs+bs]
		binary.LittleEndian.PutUint32(blk[i%bs+16:i%bs+20], 2)
		sealBlock(blk)
		if _, err := c.w.WriteAt(blk, int64(i/bs*bs)); err != nil {
			t.Fatal(err)
		}
		patched++
		off = i + len(pat)
	}
	if patched == 0 {
		t.Fatal("record not found to patch")
	}
	freed, err = v.removeExtentRefRecord(pb)
	if err != nil || freed {
		t.Fatalf("refcnt 2: freed=%v err=%v, want kept", freed, err)
	}
	if !hasRecord(b, 1) {
		t.Fatal("refcnt was not decremented to 1")
	}
}
