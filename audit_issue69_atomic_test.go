package filesystem_apfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// faultIO wraps the container backend: once the first WriteAt has happened,
// the n-th ReadAt after it fails.
type faultIO struct {
	r       containerReader
	w       containerWriter
	failAt  int
	wrote   bool
	reads   int
	fired   bool
	failErr error
}

func (f *faultIO) ReadAt(p []byte, off int64) (int, error) {
	if f.wrote {
		f.reads++
		if f.reads == f.failAt {
			f.fired = true
			return 0, f.failErr
		}
	}
	return f.r.ReadAt(p, off)
}

func (f *faultIO) WriteAt(p []byte, off int64) (int, error) {
	f.wrote = true
	return f.w.WriteAt(p, off)
}

// buildRenameImage writes a closed image holding src.txt and dst.txt (plus,
// when big, enough filler for an FS tree with index nodes).
func buildRenameImage(t *testing.T, big bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	size := int64(4 << 20)
	if big {
		size = 64 << 20
	}
	if err := FormatContainer(path, size, "Atomic"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	if big {
		for i := 0; i < 150; i++ {
			name := fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40))
			if _, err := v.CreateFile(2, name, []byte("x")); err != nil {
				t.Fatalf("CreateFile %d: %v", i, err)
			}
		}
	}
	if _, err := v.CreateFile(2, "src.txt", []byte("src")); err != nil {
		t.Fatal(err)
	}
	if _, err := v.CreateFile(2, "dst.txt", []byte("keep")); err != nil {
		t.Fatal(err)
	}
	if big && v.rootNode.IsLeaf() {
		t.Fatal("FS-tree is a single leaf; the test needs index nodes")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// An overwriting Rename that hits a container read fault at ANY point after
// its first write must leave both names, with their own inodes, on the image
// as it is when reopened. Every k-th read after the first write is faulted in
// turn, on a single-leaf tree and on one with index nodes.
func TestRenameOverwriteReadFaultAfterFirstWriteKeepsImage(t *testing.T) {
	ioErr := errors.New("injected container read fault")
	for _, big := range []bool{false, true} {
		name := "single-leaf"
		if big {
			name = "multi-level"
		}
		t.Run(name, func(t *testing.T) {
			base := buildRenameImage(t, big)
			raw, err := os.ReadFile(base)
			if err != nil {
				t.Fatal(err)
			}
			var srcID, dstID uint64
			{
				c, err := OpenContainer(base)
				if err != nil {
					t.Fatal(err)
				}
				v, err := c.OpenVolume(0)
				if err != nil {
					t.Fatal(err)
				}
				srcID, dstID = drecFileID(t, v, "src.txt"), drecFileID(t, v, "dst.txt")
				c.Close()
			}
			faulted, absorbed := 0, 0
			defer func() { t.Logf("%d faulted runs, %d absorbed by best-effort steps", faulted, absorbed) }()
			stride := 1
			if testing.Short() && big {
				stride = 7 // -short samples every 7th read; the full run faults them all
			}
			for k := 1; ; k++ {
				if k > 40 && (k-1)%stride != 0 {
					continue
				}
				path := filepath.Join(t.TempDir(), "run.apfs")
				if err := os.WriteFile(path, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				c, err := OpenContainerRW(path)
				if err != nil {
					t.Fatal(err)
				}
				v, err := c.OpenVolume(0)
				if err != nil {
					t.Fatal(err)
				}
				fio := &faultIO{r: c.r, w: c.w, failAt: k, failErr: ioErr}
				c.r, c.w = fio, fio
				var rerr error
				noPanic(t, name, func() { rerr = v.Rename(2, "src.txt", 2, "dst.txt") })
				c.r, c.w = fio.r, fio.w
				c.Close()
				if !fio.fired {
					if rerr != nil {
						t.Fatalf("clean Rename (after %d faulted reads) failed: %v", k-1, rerr)
					}
					if faulted < 4 {
						t.Fatalf("only %d post-write reads were exercised", faulted)
					}
					return
				}
				faulted++
				if rerr != nil && !errors.Is(rerr, ioErr) {
					t.Fatalf("read #%d after first write: err = %v, want the injected fault", k, rerr)
				}
				c2, err := OpenContainer(path)
				if err != nil {
					t.Fatalf("read #%d: reopen: %v", k, err)
				}
				v2, err := c2.OpenVolume(0)
				if err != nil {
					t.Fatalf("read #%d: reopen volume: %v", k, err)
				}
				if rerr == nil {
					// A best-effort step absorbed the fault: Rename then
					// reports success, so it must have completed.
					absorbed++
					if got := drecFileID(t, v2, "dst.txt"); got != srcID {
						t.Errorf("read #%d: Rename reported success but dst.txt -> inode %d, want %d", k, got, srcID)
					}
					if _, _, lerr := v2.lookupFSTreeFirst(encodeDrecKey(2, "src.txt")); !errors.Is(lerr, os.ErrNotExist) {
						t.Errorf("read #%d: Rename reported success but src.txt remains: %v", k, lerr)
					}
					c2.Close()
					if t.Failed() {
						return
					}
					continue
				}
				if got := drecFileID(t, v2, "src.txt"); got != srcID {
					t.Errorf("read #%d: src.txt -> inode %d, want %d", k, got, srcID)
				}
				if got := drecFileID(t, v2, "dst.txt"); got != dstID {
					t.Errorf("read #%d: dst.txt -> inode %d, want %d (destination lost)", k, got, dstID)
				}
				c2.Close()
				if t.Failed() {
					return
				}
			}
		})
	}
}
