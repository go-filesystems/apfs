package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bigRenameVolume formats a volume whose FS-tree has index nodes (checked),
// holding src.txt and dst.txt among many filler files; it returns the volume
// and the file ids of src.txt and dst.txt.
func bigRenameVolume(t *testing.T) (*Volume, uint64, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "big.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 64<<20, "Big"); err != nil {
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
	for i := 0; i < 600; i++ {
		name := fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40))
		if _, err := v.CreateFile(2, name, []byte("x")); err != nil {
			t.Fatalf("CreateFile %d: %v", i, err)
		}
	}
	if _, err := v.CreateFile(2, "src.txt", []byte("src")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateFile(2, "dst.txt", []byte("keep")); err != nil {
		t.Fatal(err)
	}
	if v.rootNode.IsLeaf() {
		t.Fatal("FS-tree is still a single leaf; the test needs index nodes")
	}
	return v, drecFileID(t, v, "src.txt"), drecFileID(t, v, "dst.txt")
}

func drecFileID(t *testing.T, v *Volume, name string) uint64 {
	t.Helper()
	_, val, err := v.lookupFSTreeFirst(encodeDrecKey(2, name))
	if err != nil {
		t.Fatalf("lookup %q: %v", name, err)
	}
	return binary.LittleEndian.Uint64(val[0:8])
}

// A read fault at ANY FS-tree read of an overwrite Rename leaves both names
// as they were: nothing is written until every read has been made. Run on a
// single-leaf tree and on one with index nodes (the multi-level branch).
func TestRenameOverwriteReadFaultKeepsBothNames(t *testing.T) {
	ioErr := errors.New("injected read fault")
	for _, big := range []bool{false, true} {
		name := "single-leaf"
		if big {
			name = "multi-level"
		}
		t.Run(name, func(t *testing.T) {
			var v *Volume
			var srcID, dstID uint64
			if big {
				v, srcID, dstID = bigRenameVolume(t)
			} else {
				v, srcID = renameFaultVolume(t, true)
				dstID = drecFileID(t, v, "dst.txt")
			}
			// Count the reads of a clean run's refusal-free prefix by
			// faulting each call number in turn until Rename succeeds.
			for n := 1; ; n++ {
				calls := 0
				fired := false
				v.renameLookupHook = func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
					if calls++; calls == n {
						fired = true
						return nil, nil, ioErr
					}
					return next(k)
				}
				var err error
				noPanic(t, name, func() { err = v.Rename(2, "src.txt", 2, "dst.txt") })
				v.renameLookupHook = nil
				if !fired {
					if err != nil {
						t.Fatalf("clean Rename (after %d faulted reads) failed: %v", n-1, err)
					}
					if got := drecFileID(t, v, "dst.txt"); got != srcID {
						t.Fatalf("after Rename dst.txt -> inode %d, want the source's %d", got, srcID)
					}
					if _, _, lerr := v.lookupFSTreeFirst(encodeDrecKey(2, "src.txt")); !errors.Is(lerr, os.ErrNotExist) {
						t.Fatalf("src.txt still present after Rename: %v", lerr)
					}
					if n < 4 {
						t.Fatalf("only %d lookups were exercised", n-1)
					}
					return
				}
				if !errors.Is(err, ioErr) {
					t.Fatalf("read #%d: err = %v, want the injected fault", n, err)
				}
				if got := drecFileID(t, v, "src.txt"); got != srcID {
					t.Fatalf("read #%d: src.txt -> %d, want %d", n, got, srcID)
				}
				if got := drecFileID(t, v, "dst.txt"); got != dstID {
					t.Fatalf("read #%d: dst.txt -> %d, want %d (destination lost)", n, got, dstID)
				}
			}
		})
	}
}

// The multi-level branch of Rename (index nodes) moves a file, and replaces
// an existing destination, without losing or duplicating a record.
func TestRenameMultiLevelTree(t *testing.T) {
	v, srcID, _ := bigRenameVolume(t)
	if err := v.Rename(2, "src.txt", 2, "moved.txt"); err != nil {
		t.Fatalf("plain rename: %v", err)
	}
	if got := drecFileID(t, v, "moved.txt"); got != srcID {
		t.Fatalf("moved.txt -> %d, want %d", got, srcID)
	}
	if _, _, err := v.lookupFSTreeFirst(encodeDrecKey(2, "src.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("src.txt still present: %v", err)
	}
	if err := v.Rename(2, "moved.txt", 2, "dst.txt"); err != nil {
		t.Fatalf("overwrite rename: %v", err)
	}
	if got := drecFileID(t, v, "dst.txt"); got != srcID {
		t.Fatalf("dst.txt -> %d, want %d", got, srcID)
	}
	if _, _, err := v.lookupFSTreeFirst(encodeDrecKey(2, "moved.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("moved.txt still present: %v", err)
	}
	if _, err := v.LookupInodeRecord(srcID); err != nil {
		t.Fatalf("source inode lost: %v", err)
	}
}

// A corrupt key the search probes while looking for ANOTHER record is an
// error too: read as "less" or "greater" it would send the search past the
// record and answer os.ErrNotExist for one that is there.
func TestLookupCorruptNeighbourKeyIsNotAbsent(t *testing.T) {
	v, _ := renameFaultVolume(t, true)
	r, err := newNodeReader(v.rootNode, v.rootInfo)
	if err != nil {
		t.Fatal(err)
	}
	n := r.EntryCount()
	if n < 3 {
		t.Fatalf("leaf holds %d entries, need at least 3", n)
	}
	// The last key: a corrupt middle key read as "less" would still let the
	// search find it, so only the error distinguishes the two.
	first, err := r.keyAt(n - 1)
	if err != nil {
		t.Fatal(err)
	}
	first = append([]byte(nil), first...)
	binary.LittleEndian.PutUint16(v.rootNode.data[r.tocBase+(n/2)*8:], 0xFFF0)
	if _, kerr := r.keyAt(n / 2); kerr == nil {
		t.Fatal("corruption did not make keyAt fail")
	}
	_, _, err = v.lookupFSTreeFirst(first)
	if err == nil {
		t.Fatal("lookup probing a corrupt key succeeded")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt key reported as absent: %v", err)
	}
}

// An unreadable key is an error, never "absent": callers read ErrNotExist as
// "no such record".
func TestLookupCorruptKeyIsNotAbsent(t *testing.T) {
	v, srcID := renameFaultVolume(t, false)
	if !v.rootNode.IsLeaf() {
		t.Fatal("expected a single-leaf tree")
	}
	r, err := newNodeReader(v.rootNode, v.rootInfo)
	if err != nil {
		t.Fatal(err)
	}
	// Point ONLY the target's key past the node: keyAt fails there. Read as
	// "greater", the search lands on its neighbour, which is not the target:
	// the old code answered os.ErrNotExist.
	want := encodeInodeKey(srcID)
	hit := -1
	for i := 0; i < r.EntryCount(); i++ {
		k, kerr := r.keyAt(i)
		if kerr == nil && string(k) == string(want) {
			hit = i
		}
	}
	if hit < 0 {
		t.Fatal("target key not found in the leaf")
	}
	binary.LittleEndian.PutUint16(v.rootNode.data[r.tocBase+hit*8:], 0xFFF0)
	if _, kerr := r.keyAt(hit); kerr == nil {
		t.Fatal("corruption did not make keyAt fail")
	}
	_, err = v.LookupInodeRecord(srcID)
	if err == nil {
		t.Fatal("lookup through a corrupt key succeeded")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt key reported as absent: %v", err)
	}
}
