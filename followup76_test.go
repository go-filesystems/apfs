package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
)

// A key that cannot be read in an INDEX node of a multi-level FS tree is an
// error, never "absent": the descent must not pick a child from a search that
// treated the unreadable key as "greater than the target".
func TestFindFSTreeLeafForKeyCorruptIndexKeyIsAnError(t *testing.T) {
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
		t.Fatal("FS tree is a single leaf; the test needs an index root")
	}
	r, err := newNodeReader(v.rootNode, v.rootInfo)
	if err != nil {
		t.Fatal(err)
	}
	n := r.EntryCount()
	if n == 0 {
		t.Fatal("index root has no entries")
	}
	target := encodeInodeKey(0x7777)
	// The first probe of the binary search is entry n/2.
	binary.LittleEndian.PutUint16(v.rootNode.data[r.tocBase+(n/2)*8:], 0xFFF0)
	if _, kerr := r.keyAt(n / 2); kerr == nil {
		t.Fatal("corruption did not make keyAt fail")
	}
	_, _, _, err = v.findFSTreeLeafForKey(target)
	if err == nil {
		t.Fatal("descending through a corrupt index key succeeded")
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("corrupt index key reported as absent: %v", err)
	}
	if !strings.Contains(err.Error(), "FS-tree key") {
		t.Fatalf("error = %v, want the corrupt-key error", err)
	}
}

// okThenFailWriter accepts its first write and fails every later one.
type okThenFailWriter struct {
	err   error
	calls int
}

func (w *okThenFailWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.calls == 1 {
		return len(p), nil
	}
	return 0, w.err
}

// zlib writes its 2-byte header on the first Write and buffers small input
// until Close, so a sink that fails only after the header fails at the final
// flush, in Close.
func TestZlibDeflateToPropagatesCloseErrors(t *testing.T) {
	boom := errors.New("sink full at flush")
	w := &okThenFailWriter{err: boom}
	err := zlibDeflateTo(w, []byte("hello hello hello"))
	if !errors.Is(err, boom) {
		t.Fatalf("zlibDeflateTo = %v, want the sink error", err)
	}
	if !strings.Contains(err.Error(), "close") {
		t.Fatalf("error = %v, want it raised by Close, not Write", err)
	}
	if w.calls < 2 {
		t.Fatalf("sink saw %d writes, the flush never reached it", w.calls)
	}
}

// A failed FS-tree root lookup is an error in every operation that resolves the
// root, and the image is left untouched.
func TestRootLookupFailureRefusesOperations(t *testing.T) {
	v, path, _ := followupVolume(t)
	const rootDirOID, name = 2, "src.txt"
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	v.apsb.rootTreeOID = 1 << 40 // not in the object map
	ops := map[string]func() error{
		"Rename":     func() error { return v.Rename(rootDirOID, name, rootDirOID, "renamed") },
		"DeleteFile": func() error { return v.DeleteFile(rootDirOID, name) },
	}
	for opName, op := range ops {
		err := op()
		if err == nil {
			t.Errorf("%s with an unresolvable root succeeded", opName)
		} else if !strings.Contains(err.Error(), "FS-tree root") {
			t.Errorf("%s error = %v, want the root-resolution error", opName, err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("image changed by refused operations")
	}
}
