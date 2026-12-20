package filesystem_apfs

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

// fsKeyedAtInvalid reports whether any FS-tree record is keyed at
// invalidObjKey (type 0xF, id OBJ_ID_MASK): the header an unbounded id would
// be encoded as.
func fsKeyedAtInvalid(t *testing.T, v *Volume) int {
	t.Helper()
	n := 0
	if err := v.traverseFSTree(func(k, val []byte) error {
		if len(k) >= 8 && jKeyRaw(k) == invalidObjKey {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func jKeyRaw(k []byte) uint64 {
	var h uint64
	for i := 7; i >= 0; i-- {
		h = h<<8 | uint64(k[i])
	}
	return h
}

// TestSetXAttrStreamIgnoresContainerOIDPool: the stream id keys a
// J_FILE_EXTENT and a J_DSTREAM_ID, so it is a file-system object id and must
// come from the bounded per-volume counter. nx_next_oid (the container's
// unbounded virtual-oid pool, which names tree nodes) at 1<<60 or MaxUint64
// used to yield an id that objKeyHeader turned into invalidObjKey: two
// records keyed at all ones and a successful Commit.
func TestSetXAttrStreamIgnoresContainerOIDPool(t *testing.T) {
	for _, nx := range []uint64{1 << 60, objIDMask, math.MaxUint64} {
		c, v := openObjIDVolume(t, objIDFixture(t))
		f, err := v.CreateFile(2, "f", []byte("x"))
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		c.sb.nextOID = nx
		c.allocOIDCursor = 0
		err = v.SetXAttrStream(f, "user.big", bytes.Repeat([]byte{7}, 5000))
		if n := fsKeyedAtInvalid(t, v); n != 0 {
			t.Errorf("nx_next_oid=%#x: %d record(s) keyed at all ones (err=%v)", nx, n, err)
		}
		if err == nil {
			xs, lerr := v.ListXAttrs(mustInode(t, v, f))
			if lerr != nil || len(xs) != 1 || xs[0].StreamID == 0 || xs[0].StreamID >= systemObjIDMark {
				t.Errorf("nx_next_oid=%#x: xattrs = %+v err=%v, want one stream id in user range", nx, xs, lerr)
			}
		}
		c.Close()
	}
}

func mustInode(t *testing.T, v *Volume, oid uint64) Inode {
	t.Helper()
	ino, err := v.FindInode(oid)
	if err != nil {
		t.Fatal(err)
	}
	return ino
}

// TestSetXAttrStreamRefusesExhaustedObjectIDs: with the volume's
// apfs_next_obj_id at the system mark no id can be granted, so the call is
// refused with ErrObjectIDSpace before it touches anything, including the old
// stream of a replaced xattr.
func TestSetXAttrStreamRefusesExhaustedObjectIDs(t *testing.T) {
	c, v := openObjIDVolume(t, objIDFixture(t))
	defer c.Close()
	f, err := v.CreateFile(2, "f", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetXAttrStream(f, "user.old", bytes.Repeat([]byte{1}, 5000)); err != nil {
		t.Fatal(err)
	}
	before := fsRecordCount(t, v)
	setStoredNextObjID(t, v, systemObjIDMark)
	for _, name := range []string{"user.new", "user.old"} {
		err := v.SetXAttrStream(f, name, bytes.Repeat([]byte{2}, 5000))
		if !errors.Is(err, ErrObjectIDSpace) {
			t.Fatalf("%s: err = %v, want ErrObjectIDSpace", name, err)
		}
	}
	if got := fsRecordCount(t, v); got != before {
		t.Errorf("records = %d, want %d unchanged", got, before)
	}
	if n := fsKeyedAtInvalid(t, v); n != 0 {
		t.Errorf("%d record(s) keyed at all ones", n)
	}
}
