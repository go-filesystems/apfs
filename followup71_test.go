package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// followupVolume formats a small image holding src.txt and returns the open
// volume, the image path and src's inode id. The image is read back with
// os.ReadFile: container writes go straight to the file.
func followupVolume(t *testing.T) (*Volume, string, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "followup.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<22, "Followup"); err != nil {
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
	if _, err := v.CreateFile(2, "src.txt", []byte("src")); err != nil {
		t.Fatal(err)
	}
	_, drVal, err := v.lookupFSTreeFirst(encodeDrecKey(2, "src.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return v, path, binary.LittleEndian.Uint64(drVal[0:8])
}

func readBlockZero(t *testing.T, path string, bs int) []byte {
	t.Helper()
	img, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), img[:bs]...)
}

// A failed object-map lookup for the FS-tree root is an error: block 0 holds
// the container superblock and must never be written back as an FS-tree leaf.
func TestInodeUpdateRootOmapFailureLeavesContainerSuperblock(t *testing.T) {
	cases := map[string]func(v *Volume, oid uint64) error{
		"size":         func(v *Volume, oid uint64) error { return v.updateInodeSizeOnDisk(oid, 10) },
		"size+alloced": func(v *Volume, oid uint64) error { return v.updateInodeSizeAndAllocedOnDisk(oid, 1, 4096) },
	}
	for name, call := range cases {
		t.Run(name, func(t *testing.T) {
			v, path, oid := followupVolume(t)
			bs := int(v.physicalBlockSize())
			before := readBlockZero(t, path, bs)
			v.apsb.rootTreeOID = 0xdeadbeef // no omap record maps this OID
			err := call(v, oid)
			if after := readBlockZero(t, path, bs); !bytes.Equal(before, after) {
				t.Error("block 0 (container superblock) was modified")
			}
			if err == nil {
				t.Error("update succeeded although the FS-tree root could not be resolved")
			}
		})
	}
}

func TestPaddrOfRootErrors(t *testing.T) {
	v, _, _ := followupVolume(t)
	if p, err := paddrOfRoot(v); err != nil || p == 0 {
		t.Fatalf("healthy volume: paddrOfRoot = (%d, %v)", p, err)
	}
	v.apsb.rootTreeOID = 0xdeadbeef
	p, err := paddrOfRoot(v)
	if err == nil || p != 0 {
		t.Fatalf("unmapped root: paddrOfRoot = (%d, %v), want (0, error)", p, err)
	}
	// The lookup failure itself is what is reported, not a later symptom.
	if !strings.Contains(err.Error(), "omap lookup") {
		t.Errorf("unmapped root: error %q does not name the omap lookup", err)
	}
	v.apsb = nil
	if _, err := paddrOfRoot(v); err == nil || !strings.Contains(err.Error(), "not loaded") {
		t.Errorf("nil superblock: err = %v, want a 'not loaded' error", err)
	}
}

// An unreadable key met while locating a leaf entry is an error, never
// "absent" and never a silent skip.
func TestFindFSTreeLeafForKeyCorruptKeyIsAnError(t *testing.T) {
	t.Run("target key", func(t *testing.T) {
		v, srcID := renameFaultVolume(t, false)
		r, err := newNodeReader(v.rootNode, v.rootInfo)
		if err != nil {
			t.Fatal(err)
		}
		want := encodeInodeKey(srcID)
		hit := -1
		for i := 0; i < r.EntryCount(); i++ {
			if k, kerr := r.keyAt(i); kerr == nil && bytes.Equal(k, want) {
				hit = i
			}
		}
		if hit < 0 {
			t.Fatal("target key not found")
		}
		binary.LittleEndian.PutUint16(v.rootNode.data[r.tocBase+hit*8:], 0xFFF0)
		if _, kerr := r.keyAt(hit); kerr == nil {
			t.Fatal("corruption did not make keyAt fail")
		}
		_, _, _, err = v.findFSTreeLeafForKey(want)
		if err == nil {
			t.Fatal("locating a record through a corrupt key succeeded")
		}
		if errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt key reported as absent: %v", err)
		}
	})
	t.Run("neighbour key", func(t *testing.T) {
		v, _ := renameFaultVolume(t, true)
		r, err := newNodeReader(v.rootNode, v.rootInfo)
		if err != nil {
			t.Fatal(err)
		}
		n := r.EntryCount()
		if n < 3 {
			t.Fatalf("leaf holds %d entries, need at least 3", n)
		}
		last, err := r.keyAt(n - 1)
		if err != nil {
			t.Fatal(err)
		}
		last = append([]byte(nil), last...)
		binary.LittleEndian.PutUint16(v.rootNode.data[r.tocBase+(n/2)*8:], 0xFFF0)
		if _, kerr := r.keyAt(n / 2); kerr == nil {
			t.Fatal("corruption did not make keyAt fail")
		}
		if _, _, _, err = v.findFSTreeLeafForKey(last); err == nil {
			t.Fatal("search probing a corrupt key succeeded")
		} else if errors.Is(err, os.ErrNotExist) {
			t.Fatalf("corrupt key reported as absent: %v", err)
		}
	})
}

// A rollback must restore scannedHighWater on a volume whose FS tree has index
// nodes: an allocation made inside the failed operation scans the whole tree
// and sets the flag, and that scan must not outlive the rollback (a later
// allocation would otherwise skip the scan against a tree that changed back).
// Rename is the only user of the undo journal, and it allocates only when a
// leaf splits, so the allocation is made here inside the same journal.
func TestUndoRollbackRestoresScannedHighWaterMultiLevel(t *testing.T) {
	path := buildRenameImage(t, true)
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	if v.rootNode.IsLeaf() {
		t.Fatal("FS tree is a single leaf; the test needs index nodes")
	}
	if v.scannedHighWater {
		t.Fatal("a freshly opened volume has already scanned")
	}
	undo := v.beginUndo()
	if _, err := v.nextFreeBlockN(1); err != nil {
		t.Fatal(err)
	}
	if !v.scannedHighWater {
		t.Fatal("the allocation did not scan the high-water mark; the test cannot observe the restore")
	}
	opErr := errors.New("operation failed")
	undo.finish(&opErr)
	if v.scannedHighWater {
		t.Fatal("rollback left scannedHighWater set")
	}
	// A committed operation keeps the scan.
	undo = v.beginUndo()
	if _, err := v.nextFreeBlockN(1); err != nil {
		t.Fatal(err)
	}
	var okErr error
	undo.finish(&okErr)
	if !v.scannedHighWater {
		t.Fatal("a successful operation lost its scan")
	}
}

// OverwriteFile on an inode that does not exist must refuse before it touches
// the image.
func TestOverwriteFileMissingInodeLeavesImageUntouched(t *testing.T) {
	for _, data := range [][]byte{[]byte("payload"), nil} {
		v, path, _ := followupVolume(t)
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		err = v.OverwriteFile(0x7777, data)
		if err == nil {
			t.Fatalf("OverwriteFile(len=%d) of a missing inode succeeded", len(data))
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want one wrapping os.ErrNotExist", err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("image changed by a refused OverwriteFile(len=%d)", len(data))
		}
	}
}

// failingWriter is an io.Writer that always fails with err.
type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestZlibDeflateToPropagatesWriteErrors(t *testing.T) {
	boom := errors.New("sink full")
	if err := zlibDeflateTo(failingWriter{boom}, bytes.Repeat([]byte("a"), 1<<16)); !errors.Is(err, boom) {
		t.Fatalf("zlibDeflateTo = %v, want the sink error", err)
	}
	if err := zlibDeflateTo(failingWriter{boom}, nil); !errors.Is(err, boom) {
		t.Fatalf("zlibDeflateTo (close path) = %v, want the sink error", err)
	}
	z, err := zlibDeflate([]byte("hello hello hello"))
	if err != nil || len(z) == 0 {
		t.Fatalf("zlibDeflate = (%d bytes, %v)", len(z), err)
	}
}

// findMaxRemainingSnapXID reports an unreadable snap-meta tree instead of
// answering "no snapshot left".
func TestFindMaxRemainingSnapXIDReportsUnreadableTree(t *testing.T) {
	v, _, _ := followupVolume(t)
	v.SetSuppressSnapshotGuard(true)
	if _, err := v.CreateSnapshot("one"); err != nil {
		t.Fatal(err)
	}
	if got, err := v.findMaxRemainingSnapXID(); err != nil || got == 0 {
		t.Fatalf("healthy tree: (%d, %v)", got, err)
	}
	v.apsb.snapMetaOID = 1 << 40 // outside the container
	if got, err := v.findMaxRemainingSnapXID(); err == nil {
		t.Fatalf("unreadable snap-meta tree reported as (%d, nil)", got)
	}
}
