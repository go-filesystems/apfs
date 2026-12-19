package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// streamXAttr returns the stream xattr `name` of file oid and its payload.
func streamXAttr(t *testing.T, v *Volume, oid uint64, name string) (XAttr, []byte) {
	t.Helper()
	xs, err := v.ListXAttrs(mustInode(t, v, oid))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range xs {
		if x.Name == name {
			body, err := v.ReadXAttrStream(x)
			if err != nil {
				t.Fatalf("ReadXAttrStream: %v", err)
			}
			return x, body
		}
	}
	t.Fatalf("xattr %q not found", name)
	return XAttr{}, nil
}

// allocState is what the allocator and the space accounting say right now.
type allocState struct {
	bitmap   []byte
	extRef   string // the extent-ref tree's records, rendered
	allocCnt uint64
	fsRecs   int
}

func renderExtRef(t *testing.T, c *Container, v *Volume) string {
	t.Helper()
	if v.apsb == nil || v.apsb.extentRefOID == 0 {
		return ""
	}
	raw, err := c.readBlock(v.apsb.extentRefOID)
	if err != nil {
		t.Fatal(err)
	}
	node, err := readBTreeNode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !node.IsLeaf() {
		t.Fatal("fixture extent-ref tree is not a leaf")
	}
	info, err := readRootBTreeInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := readAllLeafEntries(node, info)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, e := range ents {
		fmt.Fprintf(&sb, "%x=%x;", e.key, e.val)
	}
	return sb.String()
}

func readAllocState(t *testing.T, c *Container, v *Volume) allocState {
	t.Helper()
	loc, err := c.locateChunkZero()
	if err != nil || loc == nil {
		t.Fatalf("locateChunkZero: %v", err)
	}
	st := allocState{
		bitmap: append([]byte(nil), loc.bitmap...),
		extRef: renderExtRef(t, c, v),
		fsRecs: fsRecordCount(t, v),
	}
	paddr, err := c.omapLookup(c.containerOmap, v.apsbOID, ^uint64(0))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.readBlock(paddr)
	if err != nil {
		t.Fatal(err)
	}
	st.allocCnt = binary.LittleEndian.Uint64(raw[0x58:0x60])
	return st
}

// A replacement that cannot be allocated is refused and leaves the live xattr
// as it was: same payload, same extent, same extent-ref record, same bitmap and
// allocation count. (The refusal used to come after the old extent had been
// freed, leaving the xattr pointing at released blocks.)
func TestSetXAttrStreamReplaceNoSpaceKeepsOldStream(t *testing.T) {
	c, v := auditFreshVolume(t)
	f, err := v.CreateFile(2, "f", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	old := bytes.Repeat([]byte{0x11}, 5000)
	if err := v.SetXAttrStream(f, "user.s", old); err != nil {
		t.Fatal(err)
	}
	x0, _ := streamXAttr(t, v, f, "user.s")
	before := readAllocState(t, c, v)

	huge := make([]byte, c.blockLimit()*uint64(c.sb.blockSize))
	if err := v.SetXAttrStream(f, "user.s", huge); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("replace with an unallocatable payload: err = %v, want ErrNoSpace", err)
	}
	x1, body := streamXAttr(t, v, f, "user.s")
	if x1.StreamID != x0.StreamID || !bytes.Equal(body, old) {
		t.Errorf("live xattr changed: stream %d -> %d, payload intact=%v", x0.StreamID, x1.StreamID, bytes.Equal(body, old))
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
}
