package filesystem_apfs

import (
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

// rootOps lists every public writer that resolves the FS-tree root through
// paddrOfRoot, on the volume built by followupVolume (inode srcID named
// src.txt in the root directory 2) plus a five-block file bigID. The
// arguments are valid except DeleteDirectory's, which names a directory that
// does not exist: it reaches the root error only because the root is resolved
// before the lookup. writeInode is src.txt as FindInode returns it.
func rootOps(v *Volume, srcID, bigID uint64, writeInode Inode) map[string]func() error {
	data := []byte("payload")
	return map[string]func() error{
		"WriteFile":            func() error { return v.WriteFile(writeInode, []byte("new")) },
		"TruncateFileShrink":   func() error { return v.TruncateFile(bigID, 4096) },
		"CreateFile":           func() error { _, err := v.CreateFile(2, "a", data); return err },
		"CreateFileMode":       func() error { _, err := v.CreateFileMode(2, "a", data, 0o644); return err },
		"CreateFileCompressed": func() error { _, err := v.CreateFileCompressed(2, "c", bytes.Repeat(data, 64)); return err },
		"CreateSymlink":        func() error { _, err := v.CreateSymlink(2, "l", "t"); return err },
		"SetXAttr":             func() error { return v.SetXAttr(srcID, "user.x", data) },
		"SetXAttrStream":       func() error { return v.SetXAttrStream(srcID, "user.s", bytes.Repeat(data, 2048)) },
		"CreateHardlink":       func() error { return v.CreateHardlink(srcID, 2, "h") },
		"CreateDirectory":      func() error { _, err := v.CreateDirectory(2, "d", 0o755); return err },
		"DeleteFile":           func() error { return v.DeleteFile(2, "src.txt") },
		"DeleteDirectory":      func() error { return v.DeleteDirectory(2, "nodir") },
		"OverwriteFile":        func() error { return v.OverwriteFile(srcID, bytes.Repeat(data, 1024)) },
		"TruncateFile":         func() error { return v.TruncateFile(srcID, 1) },
		"Rename":               func() error { return v.Rename(2, "src.txt", 2, "renamed") },
		"CreateSparseFile":     func() error { _, err := v.CreateSparseFile(2, "s", 1<<20); return err },
		"CreateFifo":           func() error { _, err := v.CreateFifo(2, "f", 0o644); return err },
		"CreateSocket":         func() error { _, err := v.CreateSocket(2, "k", 0o644); return err },
		"CreateBlockDevice":    func() error { _, err := v.CreateBlockDevice(2, "b", 0o644, 1); return err },
		"CreateCharDevice":     func() error { _, err := v.CreateCharDevice(2, "h2", 0o644, 1); return err },
	}
}

// mapRootToBlockZero rewrites, on disk, the volume object-map leaf entry of the
// FS-tree root so that it maps to physical block 0 (the container superblock),
// after the volume is open: OpenVolume refuses such an image up front, so the
// state can only be reached by injecting it. Checksums are switched off for the
// reads that follow because the patched block is not re-sealed.
func mapRootToBlockZero(t *testing.T, v *Volume, path string) {
	t.Helper()
	rootPaddr, err := paddrOfRoot(v)
	if err != nil {
		t.Fatal(err)
	}
	bs := int(v.c.sb.blockSize)
	leaf := v.volOmap.treeOID
	buf, err := v.c.readBlock(leaf)
	if err != nil {
		t.Fatal(err)
	}
	var want [8]byte
	binary.LittleEndian.PutUint64(want[:], rootPaddr)
	if n := bytes.Count(buf, want[:]); n != 1 {
		t.Fatalf("root paddr %d appears %d times in the omap block, want exactly 1", rootPaddr, n)
	}
	copy(buf[bytes.Index(buf, want[:]):], make([]byte, 8))
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(buf, int64(leaf)*int64(bs)); err != nil {
		t.Fatal(err)
	}
	v.c.ignoreChecksums = true
	if p, err := v.c.omapLookup(v.volOmap, v.apsb.rootTreeOID, v.xidLimit); err != nil || p != 0 {
		t.Fatalf("injection failed: lookup = (%d, %v), want (0, nil)", p, err)
	}
}

// Every writer that resolves the FS-tree root refuses, with the root error and
// without touching the image, when the root cannot be trusted: the volume
// superblock is not loaded, or the object map maps the root to block 0. These
// are the refusals paddrOfRoot adds over a bare omapLookup.
func TestRootPaddrHelperRefusesUntrustedRoot(t *testing.T) {
	states := []struct {
		name   string
		inject func(t *testing.T, v *Volume, path string)
		want   string
	}{
		{"block zero", mapRootToBlockZero, "block 0"},
		{"superblock not loaded", func(t *testing.T, v *Volume, path string) { v.apsb = nil }, "not loaded"},
	}
	for _, st := range states {
		t.Run(st.name, func(t *testing.T) {
			v, path, srcID := followupVolume(t)
			bigID, err := v.CreateFile(2, "big.bin", bytes.Repeat([]byte{7}, 5*4096))
			if err != nil {
				t.Fatal(err)
			}
			writeInode, err := v.FindInode(srcID)
			if err != nil {
				t.Fatal(err)
			}
			st.inject(t, v, path)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for name, op := range rootOps(v, srcID, bigID, writeInode) {
				func() {
					defer func() {
						if r := recover(); r != nil {
							t.Errorf("%s panicked instead of refusing: %v", name, r)
						}
					}()
					err := op()
					if err == nil {
						t.Errorf("%s succeeded on an untrusted root", name)
						return
					}
					if !strings.Contains(err.Error(), st.want) || !strings.Contains(strings.ToLower(err.Error()), "fs-tree root") {
						t.Errorf("%s error = %v, want the FS-tree root error mentioning %q", name, err, st.want)
					}
				}()
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("image changed by refused operations")
			}
		})
	}
}
