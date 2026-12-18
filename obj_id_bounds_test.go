package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

// Apple File System Reference, j_key_t (p.72): OBJ_ID_MASK 0x0fffffffffffffff,
// OBJ_TYPE_SHIFT 60, SYSTEM_OBJ_ID_MARK 0x0fffffff00000000. A caller-supplied
// id that does not fit below the mark would be OR-ed over the type nibble of
// every key built from it.

// badObjIDs are the boundary ids: the first reserved id, ids with a bit above
// OBJ_ID_MASK (the type nibble), and the all-ones id.
var badObjIDs = []uint64{
	systemObjIDMark,
	objIDMask,
	1<<60 | 2,
	1<<63 | 2,
	math.MaxUint64,
}

// fsRecordCount counts the FS-tree records.
func fsRecordCount(t *testing.T, v *Volume) int {
	t.Helper()
	n := 0
	if err := v.traverseFSTree(func(k, val []byte) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

// injectFSRecord upserts one raw record into the single-leaf FS-tree root.
func injectFSRecord(t *testing.T, v *Volume, key, val []byte) {
	t.Helper()
	if !v.rootNode.IsLeaf() {
		t.Fatal("fixture FS-tree root is not a leaf")
	}
	bs := v.physicalBlockSize()
	rootPaddr, err := paddrOfRoot(v)
	if err != nil {
		t.Fatal(err)
	}
	xid := v.rootNode.hdr.xid
	if xid == 0 {
		xid = defaultFormatXID
	}
	existing, err := readAllLeafEntries(v.rootNode, v.rootInfo)
	if err != nil {
		t.Fatal(err)
	}
	all := upsertEntry(append([]fsLeafKV(nil), existing...), key, val)
	leaf, err := emitFSTreeLeafExplicit(all, int(bs), v.apsb.rootTreeOID, xid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.c.w.WriteAt(leaf, int64(rootPaddr*bs)); err != nil {
		t.Fatal(err)
	}
	if err := v.reloadRoot(rootPaddr); err != nil {
		t.Fatal(err)
	}
}

func TestEntryPointsRefuseOutOfRangeObjectIDs(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	ino, err := v.CreateFile(2, "keep", []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateDirectory(2, "dir", 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		call func(id uint64) error
	}{
		{"CreateFile", func(id uint64) error { _, e := v.CreateFile(id, "n", []byte("x")); return e }},
		{"CreateFileMode", func(id uint64) error { _, e := v.CreateFileMode(id, "n", []byte("x"), 0o644); return e }},
		{"CreateFileCompressed", func(id uint64) error { _, e := v.CreateFileCompressed(id, "n", []byte("x")); return e }},
		{"CreateFileCompressedCodec", func(id uint64) error {
			_, e := v.CreateFileCompressedCodec(id, "n", []byte("x"), CompressAuto)
			return e
		}},
		{"CreateSymlink", func(id uint64) error { _, e := v.CreateSymlink(id, "n", "t"); return e }},
		{"CreateDirectory", func(id uint64) error { _, e := v.CreateDirectory(id, "n", 0o755); return e }},
		{"CreateSparseFile", func(id uint64) error { _, e := v.CreateSparseFile(id, "n", 4096); return e }},
		{"CreateFifo", func(id uint64) error { _, e := v.CreateFifo(id, "n", 0o600); return e }},
		{"CreateSocket", func(id uint64) error { _, e := v.CreateSocket(id, "n", 0o600); return e }},
		{"CreateBlockDevice", func(id uint64) error { _, e := v.CreateBlockDevice(id, "n", 0o600, 1); return e }},
		{"CreateCharDevice", func(id uint64) error { _, e := v.CreateCharDevice(id, "n", 0o600, 1); return e }},
		{"SetXAttr", func(id uint64) error { return v.SetXAttr(id, "user.x", []byte("v")) }},
		{"SetXAttrStream", func(id uint64) error { return v.SetXAttrStream(id, "user.big", []byte("v")) }},
		{"CreateHardlink target", func(id uint64) error { return v.CreateHardlink(id, 2, "h") }},
		{"CreateHardlink parent", func(id uint64) error { return v.CreateHardlink(ino, id, "h") }},
		{"DeleteFile", func(id uint64) error { return v.DeleteFile(id, "keep") }},
		{"DeleteDirectory", func(id uint64) error { return v.DeleteDirectory(id, "dir") }},
		{"Rename old parent", func(id uint64) error { return v.Rename(id, "keep", 2, "z") }},
		{"Rename new parent", func(id uint64) error { return v.Rename(2, "keep", id, "z") }},
		{"TruncateFile", func(id uint64) error { return v.TruncateFile(id, 0) }},
		{"OverwriteFile", func(id uint64) error { return v.OverwriteFile(id, []byte("x")) }},
		{"WriteFile", func(id uint64) error { return v.WriteFile(Inode{ID: id}, []byte("x")) }},
		{"WriteFileInPlace", func(id uint64) error { return v.WriteFileInPlace(Inode{ID: id}, []byte("x")) }},
		{"LookupInodeRecord", func(id uint64) error { _, e := v.LookupInodeRecord(id); return e }},
		{"LookupInodeRawValue", func(id uint64) error { _, e := v.LookupInodeRawValue(id); return e }},
		{"FindInode", func(id uint64) error { _, e := v.FindInode(id); return e }},
	}
	for _, tc := range cases {
		for _, id := range badObjIDs {
			before := fsRecordCount(t, v)
			err := tc.call(id)
			if !errors.Is(err, ErrObjectID) {
				t.Errorf("%s(%#x): err = %v, want ErrObjectID", tc.name, id, err)
			}
			if after := fsRecordCount(t, v); after != before {
				t.Errorf("%s(%#x): FS-tree went from %d to %d records", tc.name, id, before, after)
			}
		}
	}
	if got := maxObjIDInUse(t, v); got >= systemObjIDMark {
		t.Fatalf("an id %#x at or above SYSTEM_OBJ_ID_MARK was stored", got)
	}
}

// The last user id and the ids just below the mark stay accepted: the bound
// is exclusive at SYSTEM_OBJ_ID_MARK and no tighter.
func TestEntryPointAcceptsHighestUserObjectID(t *testing.T) {
	if err := checkObjID("x", systemObjIDMark-1); err != nil {
		t.Fatal(err)
	}
	if err := checkObjID("x", 0); err != nil {
		t.Fatal(err)
	}
	if err := checkObjID("x", systemObjIDMark); !errors.Is(err, ErrObjectID) {
		t.Fatalf("mark: %v", err)
	}
}

func TestObjKeyHeaderRefusesTypeNibbleOverlap(t *testing.T) {
	if got := objKeyHeader(5, jTypeInode); got != 5|uint64(jTypeInode)<<60 {
		t.Fatalf("header = %#x", got)
	}
	if got := objKeyHeader(objIDMask, jTypeInode); got != objIDMask|uint64(jTypeInode)<<60 {
		t.Fatalf("max id header = %#x", got)
	}
	for _, id := range []uint64{1 << 60, 1<<60 | 2, math.MaxUint64} {
		if got := objKeyHeader(id, jTypeInode); got != invalidObjKey {
			t.Errorf("objKeyHeader(%#x) = %#x, want the invalid key", id, got)
		}
	}
	// The encoders carry it through: no key is built under another type.
	if k := encodeInodeKey(1<<60 | 2); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeInodeKey(1<<60|2) = %x", k)
	}
	if k := encodeDrecKey(1<<62, "n"); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeDrecKey = %x", k)
	}
	if k := encodeXattrKey(1<<63, "n"); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeXattrKey = %x", k)
	}
	if k := encodeSibMapKey(1 << 61); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeSibMapKey = %x", k)
	}
	if k := encodeSibLinkKey(1<<61, 3); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeSibLinkKey = %x", k)
	}
	if k := encodeFileExtentKey(1<<61, 0); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeFileExtentKey = %x", k)
	}
	if k := encodeDStreamIDKey(1 << 61); binary.LittleEndian.Uint64(k) != invalidObjKey {
		t.Errorf("encodeDStreamIDKey = %x", k)
	}
}

// A crafted SIB_LINK record whose sibling id is MaxUint64 must not wrap the
// recomputed apfs_next_obj_id to 0 at commit.
func TestCommitRefusesCraftedSiblingIDs(t *testing.T) {
	for _, sib := range []uint64{math.MaxUint64, 1 << 60, systemObjIDMark + 1} {
		path := objIDFixture(t)
		c, v := openObjIDVolume(t, path)
		ino, err := v.CreateFile(2, "a", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		injectFSRecord(t, v, encodeSibLinkKey(ino, sib), encodeSibLinkValue(2, "a"))
		err = c.Commit()
		if !errors.Is(err, ErrObjectIDSpace) {
			t.Errorf("sibling id %#x: Commit err = %v, want ErrObjectIDSpace", sib, err)
		}
		if stored := storedNextObjID(t, v); stored == 0 || stored > systemObjIDMark {
			t.Errorf("sibling id %#x: stored apfs_next_obj_id = %#x", sib, stored)
		}
		c.Close()
	}
}

// The commit scan still counts a sane SIB_LINK sibling id (the +1 is taken
// only after the bound).
func TestCommitCountsSibLinkSiblingID(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	defer c.Close()
	ino, err := v.CreateFile(2, "a", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	const sib = 77777
	injectFSRecord(t, v, encodeSibLinkKey(ino, sib), encodeSibLinkValue(2, "a"))
	if err := c.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := storedNextObjID(t, v); got != sib+1 {
		t.Fatalf("apfs_next_obj_id = %d, want %d", got, sib+1)
	}
}

// The allocator's in-use scan floors the counter with a SIB_LINK sibling id
// even when no SIB_MAP carries it, and refuses (never wraps) a crafted one.
func TestNextObjIDFloorCountsSibLinkSiblingID(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	ino, err := v.CreateFile(2, "a", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	const sib = 5000
	injectFSRecord(t, v, encodeSibLinkKey(ino, sib), encodeSibLinkValue(2, "a"))
	setStoredNextObjID(t, v, 16)
	c.Close()

	c, v = openObjIDVolume(t, path)
	defer c.Close()
	id, err := v.nextInodeOID()
	if err != nil {
		t.Fatal(err)
	}
	if id <= sib {
		t.Fatalf("allocated %d, not above the SIB_LINK sibling id %d", id, sib)
	}
}

func TestNextObjIDRefusesCraftedSibLinkSiblingID(t *testing.T) {
	path := objIDFixture(t)
	c, v := openObjIDVolume(t, path)
	ino, err := v.CreateFile(2, "a", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	injectFSRecord(t, v, encodeSibLinkKey(ino, math.MaxUint64), encodeSibLinkValue(2, "a"))
	c.Close()

	c, v = openObjIDVolume(t, path)
	defer c.Close()
	if _, err := v.nextInodeOID(); !errors.Is(err, ErrObjectIDSpace) {
		t.Fatalf("err = %v, want ErrObjectIDSpace", err)
	}
}

// poisonedImage injects the crafted image of the review of #83: a drec
// 2/"evil" whose file_id is badID, and a type-15 record keyed at the all-ones
// header (the key a poisoned encoder used to emit) holding an inode value whose
// parent is 2. It returns the poison record's key and value.
func poisonedImage(t *testing.T, v *Volume, badID uint64) (key, val []byte) {
	t.Helper()
	injectFSRecord(t, v, encodeDrecKey(2, "evil"), encodeDrecValue(badID, drecTypeRegFile))
	key = make([]byte, 8)
	binary.LittleEndian.PutUint64(key, math.MaxUint64)
	val = encodeInodeValue(0x3e7, 2, 0, 0, 0o100644)
	injectFSRecord(t, v, key, val)
	return key, val
}

// poisonRecordIntact reports whether the poison record is still present and
// still names parent 2.
func poisonRecordIntact(t *testing.T, v *Volume, key []byte) bool {
	t.Helper()
	found := false
	if err := v.traverseFSTree(func(k, val []byte) error {
		if string(k) == string(key) && len(val) >= 8 && binary.LittleEndian.Uint64(val[0:8]) == 2 {
			found = true
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return found
}

// An id read FROM THE IMAGE is as untrusted as a caller's: a crafted drec
// file_id must be refused, never turned into a key that matches a record.
func TestImageSourcedIDsAreRefused(t *testing.T) {
	var dstDir uint64
	for _, badID := range []uint64{math.MaxUint64, 1 << 60, 1<<60 | 2} {
		cases := []struct {
			name string
			call func(v *Volume) error
		}{
			{"DeleteFile", func(v *Volume) error { return v.DeleteFile(2, "evil") }},
			{"DeleteDirectory", func(v *Volume) error { return v.DeleteDirectory(2, "evil") }},
			{"Rename source", func(v *Volume) error { return v.Rename(2, "evil", dstDir, "z") }},
			{"Rename overwrite", func(v *Volume) error { return v.Rename(2, "src", 2, "evil") }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c, v := openObjIDVolume(t, objIDFixture(t))
				defer c.Close()
				// Allocate before poisoning: the poison record itself makes
				// the id counter invalid, so later allocations refuse.
				var err error
				if dstDir, err = v.CreateDirectory(2, "dst", 0o755); err != nil {
					t.Fatal(err)
				}
				if _, err = v.CreateFile(2, "src", []byte("s")); err != nil {
					t.Fatal(err)
				}
				key, _ := poisonedImage(t, v, badID)
				before := fsRecordCount(t, v)
				err = tc.call(v)
				if !errors.Is(err, ErrObjectID) {
					t.Fatalf("%s(file_id %#x): err = %v, want ErrObjectID", tc.name, badID, err)
				}
				if !poisonRecordIntact(t, v, key) {
					t.Fatalf("%s(file_id %#x): the poison record was modified or removed", tc.name, badID)
				}
				if tc.name == "DeleteFile" || tc.name == "DeleteDirectory" {
					if after := fsRecordCount(t, v); after != before {
						t.Fatalf("%s: records %d -> %d", tc.name, before, after)
					}
				}
			})
		}
	}
}

// rewriteFSRecord replaces the record at oldKey by (newKey, newVal) in the
// single-leaf FS-tree root.
func rewriteFSRecord(t *testing.T, v *Volume, oldKey, newKey, newVal []byte) {
	t.Helper()
	bs := v.physicalBlockSize()
	rootPaddr, err := paddrOfRoot(v)
	if err != nil {
		t.Fatal(err)
	}
	xid := v.rootNode.hdr.xid
	if xid == 0 {
		xid = defaultFormatXID
	}
	existing, err := readAllLeafEntries(v.rootNode, v.rootInfo)
	if err != nil {
		t.Fatal(err)
	}
	all := filterOutKeys(append([]fsLeafKV(nil), existing...), [][]byte{oldKey})
	all = upsertEntry(all, newKey, newVal)
	leaf, err := emitFSTreeLeafExplicit(all, int(bs), v.apsb.rootTreeOID, xid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.c.w.WriteAt(leaf, int64(rootPaddr*bs)); err != nil {
		t.Fatal(err)
	}
	if err := v.reloadRoot(rootPaddr); err != nil {
		t.Fatal(err)
	}
}

// setInodeParent rewrites the parent id stored in inode oid's value.
func setInodeParent(t *testing.T, v *Volume, oid, parent uint64) {
	t.Helper()
	val, err := v.LookupInodeRawValue(oid)
	if err != nil {
		t.Fatal(err)
	}
	val = append([]byte(nil), val...)
	binary.LittleEndian.PutUint64(val[0:8], parent)
	key := encodeInodeKey(oid)
	rewriteFSRecord(t, v, key, key, val)
}

// sibLinks returns copies of the J_SIBLING_LINK records of inode oid, by name.
func sibLinks(t *testing.T, v *Volume, oid uint64) map[string][2][]byte {
	t.Helper()
	out := map[string][2][]byte{}
	if err := v.traverseFSTree(func(k, val []byte) error {
		o, typ, jerr := jKeyHeader(k)
		if jerr != nil || o != oid || typ != jTypeSibLink || len(k) < 16 || len(val) < 10 {
			return nil
		}
		n := int(binary.LittleEndian.Uint16(val[8:10]))
		name := string(val[10 : 10+n])
		for len(name) > 0 && name[len(name)-1] == 0 {
			name = name[:len(name)-1]
		}
		out[name] = [2][]byte{append([]byte(nil), k...), append([]byte(nil), val...)}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// Ids stored inside records (inode parent, sibling link, xattr stream) are
// image-sourced too: each is refused with ErrObjectID.
func TestImageStoredIDsInsideRecordsAreRefused(t *testing.T) {
	const bad = uint64(math.MaxUint64)
	open := func(t *testing.T) (*Volume, func()) {
		c, v := openObjIDVolume(t, objIDFixture(t))
		return v, func() { c.Close() }
	}
	t.Run("CreateHardlink primary parent", func(t *testing.T) {
		v, done := open(t)
		defer done()
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		setInodeParent(t, v, f, bad)
		if err := v.CreateHardlink(f, 2, "h"); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
	t.Run("FindInode parent", func(t *testing.T) {
		v, done := open(t)
		defer done()
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		setInodeParent(t, v, f, bad)
		if _, err := v.FindInode(f); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
	t.Run("Rename ancestor walk", func(t *testing.T) {
		v, done := open(t)
		defer done()
		a, err := v.CreateDirectory(2, "a", 0o755)
		if err != nil {
			t.Fatal(err)
		}
		b, err := v.CreateDirectory(2, "b", 0o755)
		if err != nil {
			t.Fatal(err)
		}
		setInodeParent(t, v, b, bad)
		if err := v.Rename(2, "a", b, "x"); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID (dir %d)", err, a)
		}
	})
	t.Run("Rename destination drec without inode", func(t *testing.T) {
		v, done := open(t)
		defer done()
		if _, err := v.CreateFile(2, "src", []byte("s")); err != nil {
			t.Fatal(err)
		}
		injectFSRecord(t, v, encodeDrecKey(2, "evil"), encodeDrecValue(bad, drecTypeRegFile))
		if err := v.Rename(2, "src", 2, "evil"); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
	t.Run("DeleteFile alias sibling id", func(t *testing.T) {
		v, done := open(t)
		defer done()
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.CreateHardlink(f, 2, "h"); err != nil {
			t.Fatal(err)
		}
		kv := sibLinks(t, v, f)["h"]
		nk := append([]byte(nil), kv[0]...)
		binary.LittleEndian.PutUint64(nk[8:16], bad)
		rewriteFSRecord(t, v, kv[0], nk, kv[1])
		if err := v.DeleteFile(2, "h"); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
	t.Run("DeleteFile survivor sibling id", func(t *testing.T) {
		v, done := open(t)
		defer done()
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.CreateHardlink(f, 2, "h"); err != nil {
			t.Fatal(err)
		}
		kv := sibLinks(t, v, f)["f"]
		nk := append([]byte(nil), kv[0]...)
		binary.LittleEndian.PutUint64(nk[8:16], bad)
		rewriteFSRecord(t, v, kv[0], nk, kv[1])
		if err := v.DeleteFile(2, "h"); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
	t.Run("DeleteFile survivor parent id", func(t *testing.T) {
		v, done := open(t)
		defer done()
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.CreateHardlink(f, 2, "h"); err != nil {
			t.Fatal(err)
		}
		kv := sibLinks(t, v, f)["f"]
		nv := append([]byte(nil), kv[1]...)
		binary.LittleEndian.PutUint64(nv[0:8], bad)
		rewriteFSRecord(t, v, kv[0], kv[0], nv)
		if err := v.DeleteFile(2, "h"); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
	t.Run("SetXAttrStream old stream id", func(t *testing.T) {
		v, done := open(t)
		defer done()
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if err := v.SetXAttrStream(f, "user.big", []byte("v")); err != nil {
			t.Fatal(err)
		}
		key := encodeXattrKey(f, "user.big")
		val, found, err := v.lookupExisting(key)
		if err != nil || !found {
			t.Fatalf("xattr lookup: found=%v err=%v", found, err)
		}
		val = append([]byte(nil), val...)
		binary.LittleEndian.PutUint64(val[4:12], bad)
		rewriteFSRecord(t, v, key, key, val)
		if err := v.SetXAttrStream(f, "user.big", []byte("w")); !errors.Is(err, ErrObjectID) {
			t.Fatalf("err = %v, want ErrObjectID", err)
		}
	})
}

// Boundary seeds for the entry-point fuzz target.
func FuzzObjectIDEntryPoints(f *testing.F) {
	for _, id := range badObjIDs {
		f.Add(id)
	}
	f.Add(uint64(2))
	f.Add(uint64(systemObjIDMark - 1))
	f.Fuzz(func(t *testing.T, id uint64) {
		p := objIDFixture(t)
		c, v := openObjIDVolume(t, p)
		defer c.Close()
		before := fsRecordCount(t, v)
		calls := []struct {
			name string
			call func() error
		}{
			{"CreateFile", func() error { _, e := v.CreateFile(id, "f", []byte("x")); return e }},
			{"CreateDirectory", func() error { _, e := v.CreateDirectory(id, "d", 0o755); return e }},
			{"SetXAttr", func() error { return v.SetXAttr(id, "user.x", []byte("v")) }},
			{"CreateHardlink", func() error { return v.CreateHardlink(id, 2, "h") }},
			{"DeleteFile", func() error { return v.DeleteFile(id, "f") }},
			{"Rename", func() error { return v.Rename(id, "f", 2, "g") }},
			{"LookupInodeRecord", func() error { _, e := v.LookupInodeRecord(id); return e }},
		}
		for _, cl := range calls {
			err := cl.call()
			if id >= systemObjIDMark {
				if !errors.Is(err, ErrObjectID) {
					t.Fatalf("%s(%#x): %v, want ErrObjectID", cl.name, id, err)
				}
				if fsRecordCount(t, v) != before {
					t.Fatalf("%s(%#x) changed the tree", cl.name, id)
				}
			}
		}
		if got := maxObjIDInUse(t, v); got >= systemObjIDMark {
			t.Fatalf("stored id %#x", got)
		}
	})
}
