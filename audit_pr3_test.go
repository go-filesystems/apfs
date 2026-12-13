package filesystem_apfs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-volumes/gpt"
)

// A Rename whose source is refused (nlink=2) must leave an existing
// destination in place: the refusal used to come after the destination had
// been deleted.
func TestRenameRefusedSourceKeepsDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keep.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<22, "Keep"); err != nil {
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
	if _, err := v.CreateFile(2, "primary.txt", []byte("src")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateFile(2, "dst.txt", []byte("keep")); err != nil {
		t.Fatal(err)
	}
	_, drVal, err := v.lookupFSTreeFirst(encodeDrecKey(2, "primary.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.CreateHardlink(binary.LittleEndian.Uint64(drVal[0:8]), 2, "alias.txt"); err != nil {
		t.Fatalf("CreateHardlink: %v", err)
	}
	noPanic(t, "rename nlink=2 over dst", func() {
		if err := v.Rename(2, "primary.txt", 2, "dst.txt"); err == nil {
			t.Error("Rename of an nlink=2 source succeeded")
		}
	})
	if _, _, err := v.lookupFSTreeFirst(encodeDrecKey(2, "dst.txt")); err != nil {
		t.Fatalf("destination lost after a refused rename: %v", err)
	}
	if _, _, err := v.lookupFSTreeFirst(encodeDrecKey(2, "primary.txt")); err != nil {
		t.Fatalf("source lost after a refused rename: %v", err)
	}
}

// A regular-file overwrite still works once the source is validated first.
func TestRenameOverwriteAfterEarlyValidation(t *testing.T) {
	fs, err := Format(filepath.Join(t.TempDir(), "ow.apfs"), 8<<20, FormatConfig{Label: "OW"})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if err := fs.WriteFile("/a", []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteFile("/b", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fs.Rename("/a", "/b"); err != nil {
		t.Fatalf("Rename over a regular file: %v", err)
	}
	got, err := fs.ReadFile("/b")
	if err != nil || string(got) != "new" {
		t.Fatalf("after overwrite: %q, %v; want \"new\"", got, err)
	}
	if _, err := fs.Stat("/a"); err == nil {
		t.Fatal("source name still present after rename")
	}
}

// The ancestor walk ends quietly only at the root or on a missing inode;
// an unreadable or short ancestor refuses the move.
func TestWalkAncestorsRefusesUnreadable(t *testing.T) {
	ioErr := errors.New("injected read fault")
	parentOf := func(p uint64) []byte {
		b := make([]byte, 92)
		binary.LittleEndian.PutUint64(b[0:8], p)
		return b
	}
	cases := []struct {
		name    string
		lookup  func([]byte) ([]byte, []byte, error)
		wantErr bool
	}{
		{"read fault", func([]byte) ([]byte, []byte, error) { return nil, nil, ioErr }, true},
		{"short val", func([]byte) ([]byte, []byte, error) { return nil, make([]byte, 7), nil }, true},
		{"missing", func([]byte) ([]byte, []byte, error) { return nil, nil, os.ErrNotExist }, false},
		{"wrapped missing", func([]byte) ([]byte, []byte, error) {
			return nil, nil, &os.PathError{Op: "lookup", Path: "x", Err: os.ErrNotExist}
		}, false},
		{"reaches root", func([]byte) ([]byte, []byte, error) { return nil, parentOf(apfsRootDirParent), nil }, false},
		{"cycle", func([]byte) ([]byte, []byte, error) { return nil, parentOf(500), nil }, true},
	}
	for _, tc := range cases {
		var err error
		noPanic(t, tc.name, func() { err = walkAncestors(9999, 500, tc.lookup) })
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err=%v, wantErr=%v", tc.name, err, tc.wantErr)
		}
		if tc.name == "read fault" && !errors.Is(err, ioErr) {
			t.Errorf("read fault not wrapped: %v", err)
		}
	}
	// dirID met on the way up.
	chain := map[uint64]uint64{500: 400, 400: 9999}
	lookup := func(k []byte) ([]byte, []byte, error) {
		oid := binary.LittleEndian.Uint64(k[0:8]) &^ (0xF << 60)
		p, ok := chain[oid]
		if !ok {
			return nil, nil, os.ErrNotExist
		}
		return nil, parentOf(p), nil
	}
	if err := walkAncestors(9999, 500, lookup); err == nil {
		t.Error("ancestor two levels up equal to dirID not refused")
	}
}

// An empty file's 0/0 J_DSTREAM reads 0/0 under both xfield layouts at
// different offsets; xf_used_data picks the layout that produced it.
func TestFindDStreamSizeOffsetUsedDataBreaksTie(t *testing.T) {
	// count=3: name (size 5), dstream (size 40), one more field (size 8).
	// dataStart = 16. Unpadded layout: dstream at 28, data ends at 76
	// (used 60). Padded layout: dstream at 24, data ends at 72 (used 56).
	mk := func(used uint16) []byte {
		b := make([]byte, 80)
		binary.LittleEndian.PutUint16(b[0:2], 3)
		binary.LittleEndian.PutUint16(b[2:4], used)
		hdr := func(i int, typ byte, size uint16) {
			b[4+i*4] = typ
			binary.LittleEndian.PutUint16(b[4+i*4+2:4+i*4+4], size)
		}
		hdr(0, 0x04, 5)
		hdr(1, 0x08, 40)
		hdr(2, 0x0D, 8)
		return b
	}
	for _, tc := range []struct {
		used uint16
		want int
	}{{56, 24}, {60, 28}, {0, 28}} {
		off, ok := findDStreamSizeOffset(mk(tc.used))
		if !ok || off != tc.want {
			t.Errorf("used=%d: got (%d, %v), want (%d, true)", tc.used, off, ok, tc.want)
		}
	}
}

// A decmpfs header declaring size 0 is an empty file: nothing is decoded,
// however large the stream behind it. An unknown type stays an error.
func TestDecmpfsZeroSizeDecodesNothing(t *testing.T) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(make([]byte, 4<<20)); err != nil {
		t.Fatal(err)
	}
	zw.Close()
	full := append(makeDecmpfsHeader(decmpfsTypeZlibInline, 0), buf.Bytes()...)
	got, err := decompressDecmpfs(full, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("size 0 over a 4 MiB stream: len=%d, err=%v; want empty", len(got), err)
	}
	for _, typ := range []uint32{0, 2, 99} {
		if _, err := decompressDecmpfs(makeDecmpfsHeader(typ, 0), nil); err == nil {
			t.Errorf("unknown type %d with size 0 accepted", typ)
		}
	}
}

// renameFaultVolume formats a volume holding src.txt ("src") and, when
// withDst, dst.txt ("keep"); it returns the volume and src's inode id.
func renameFaultVolume(t *testing.T, withDst bool) (*Volume, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fault.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<22, "Fault"); err != nil {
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
	if withDst {
		if _, err := v.CreateFile(2, "dst.txt", []byte("keep")); err != nil {
			t.Fatal(err)
		}
	}
	_, drVal, err := v.lookupFSTreeFirst(encodeDrecKey(2, "src.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return v, binary.LittleEndian.Uint64(drVal[0:8])
}

// Each FS-tree read Rename makes is a refusal of its own: a fault there
// must come back as that fault (not as a later "too short"), and must leave
// the source where it was.
func TestRenameLookupFaultsRefuse(t *testing.T) {
	ioErr := errors.New("injected read fault")
	cases := []struct {
		name    string
		withDst bool
		// hook is built per case once src's inode key is known.
		hook    func(srcInode []byte) func([]byte, func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error)
		wantErr error // nil: any error will do
	}{
		{"source inode unreadable", false, func(srcInode []byte) func([]byte, func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
			return func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
				if bytes.Equal(k, srcInode) {
					return nil, nil, ioErr
				}
				return next(k)
			}
		}, ioErr},
		{"destination drec unreadable", false, func([]byte) func([]byte, func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
			dst := encodeDrecKey(2, "dst.txt")
			return func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
				if bytes.Equal(k, dst) {
					return nil, nil, ioErr
				}
				return next(k)
			}
		}, ioErr},
		{"source inode unreadable after the destination is removed", true, func(srcInode []byte) func([]byte, func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
			n := 0
			return func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
				if bytes.Equal(k, srcInode) {
					if n++; n == 2 {
						return nil, nil, ioErr
					}
				}
				return next(k)
			}
		}, ioErr},
		{"source inode refused after the destination is removed", true, func(srcInode []byte) func([]byte, func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
			n := 0
			return func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
				kk, val, err := next(k)
				if err == nil && bytes.Equal(k, srcInode) {
					if n++; n == 2 {
						val = append([]byte(nil), val...)
						binary.LittleEndian.PutUint32(val[56:60], 2) // nlink=2
					}
				}
				return kk, val, err
			}
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, srcID := renameFaultVolume(t, tc.withDst)
			v.renameLookupHook = tc.hook(encodeInodeKey(srcID))
			var err error
			noPanic(t, tc.name, func() { err = v.Rename(2, "src.txt", 2, "dst.txt") })
			v.renameLookupHook = nil
			if err == nil {
				t.Fatal("Rename succeeded through a forced fault")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want it to wrap %v", err, tc.wantErr)
			}
			if _, _, lerr := v.lookupFSTreeFirst(encodeDrecKey(2, "src.txt")); lerr != nil {
				t.Fatalf("source lost after a refused rename: %v", lerr)
			}
		})
	}
}

// gptImage builds a device of devSize bytes whose GPT holds one Apple_APFS
// entry spanning [startLBA, endLBA].
func gptImage(t *testing.T, devSize int, startLBA, endLBA uint64) *os.File {
	t.Helper()
	img := make([]byte, devSize)
	hdr := img[gptSectorSize : 2*gptSectorSize]
	copy(hdr[0:8], "EFI PART")
	binary.LittleEndian.PutUint64(hdr[0x48:0x50], 2)
	binary.LittleEndian.PutUint32(hdr[0x50:0x54], 128)
	binary.LittleEndian.PutUint32(hdr[0x54:0x58], 128)
	entry := img[2*gptSectorSize : 2*gptSectorSize+128]
	copy(entry[0:16], gpt.AppleAPFSGUID[:])
	entry[16] = 1 // non-zero unique GUID
	binary.LittleEndian.PutUint64(entry[0x20:0x28], startLBA)
	binary.LittleEndian.PutUint64(entry[0x28:0x30], endLBA)
	path := filepath.Join(t.TempDir(), "gpt.img")
	if err := os.WriteFile(path, img, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// An end-before-start entry that starts AT the device's end leaves nothing
// to fence: it is refused, never returned as (end, 0) — 0 is "unknown".
func TestFindAPFSPartitionExtentEmptyAtDeviceEnd(t *testing.T) {
	const devSize = 4 << 20
	off, length, err := findAPFSPartitionExtent(gptImage(t, devSize, devSize/gptSectorSize, 100))
	if err == nil {
		t.Fatalf("empty partition at the device end accepted: (off=%d, len=%d)", off, length)
	}
	if !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("refused for another reason than emptiness: %v", err)
	}
}

// A GPT Apple_APFS entry whose end LBA precedes its start is reported with
// length 0 by gpt; the writer must still be fenced, at the device's end.
func TestFindAPFSPartitionExtentEndBeforeStart(t *testing.T) {
	const devSize = 4 << 20
	off, length, err := findAPFSPartitionExtent(gptImage(t, devSize, 2048, 100)) // end < start
	if err != nil {
		t.Fatalf("findAPFSPartitionExtent: %v", err)
	}
	if off != 2048*gptSectorSize || length != devSize-off {
		t.Fatalf("got (off=%d, len=%d), want (%d, %d)", off, length, 2048*gptSectorSize, devSize-2048*gptSectorSize)
	}
}
