package filesystem_apfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// nthReadFault fails the n-th ReadAt after it is installed.
type nthReadFault struct {
	r     containerReader
	n     int
	reads int
	fired bool
	err   error
}

func (f *nthReadFault) ReadAt(p []byte, off int64) (int, error) {
	f.reads++
	if f.reads == f.n {
		f.fired = true
		return 0, f.err
	}
	return f.r.ReadAt(p, off)
}

// Every read Commit makes, including the FS-tree scan that refreshes
// apfs_next_obj_id, must report its failure.
func TestCommitReportsEveryReadFault(t *testing.T) {
	ioErr := errors.New("injected container read fault")
	raw, err := os.ReadFile(buildRenameImage(t, true))
	if err != nil {
		t.Fatal(err)
	}
	faulted := 0
	path := filepath.Join(t.TempDir(), "run.apfs") // one file, rewritten per run
	for k := 1; ; k++ {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := OpenContainerRW(path)
		if err != nil {
			t.Fatal(err)
		}
		fr := &nthReadFault{r: c.r, n: k, err: ioErr}
		c.r = fr
		cerr := c.Commit()
		c.r = fr.r
		c.Close()
		if !fr.fired {
			if cerr != nil {
				t.Fatalf("clean Commit failed: %v", cerr)
			}
			break
		}
		faulted++
		if !errors.Is(cerr, ioErr) {
			t.Errorf("read #%d of Commit: err = %v, want the injected fault", k, cerr)
		}
	}
	if faulted < 5 {
		t.Fatalf("only %d reads were exercised", faulted)
	}
}

// The third hard link takes the incremental path that scans the FS tree for
// the primary directory record's type; a read fault there must fail the call.
func TestCreateHardlinkReportsEveryReadFault(t *testing.T) {
	ioErr := errors.New("injected container read fault")
	path := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 64<<20, "Links"); err != nil {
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
	// Filler so that the FS tree has index nodes and the scan reads blocks.
	for i := 0; i < 150; i++ {
		name := fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40))
		if _, err := v.CreateFile(2, name, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if v.rootNode.IsLeaf() {
		t.Fatal("FS-tree is a single leaf; the test needs index nodes")
	}
	target, err := v.CreateFile(2, "t.txt", []byte("t"))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"l1", "l2"} {
		if err := v.CreateHardlink(target, 2, n); err != nil {
			t.Fatalf("CreateHardlink %s: %v", n, err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	faulted := 0
	p := filepath.Join(t.TempDir(), "run.apfs") // one file, rewritten per run
	for k := 1; ; k++ {
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := OpenContainerRW(p)
		if err != nil {
			t.Fatal(err)
		}
		v, err := c.OpenVolume(0)
		if err != nil {
			t.Fatal(err)
		}
		fr := &nthReadFault{r: c.r, n: k, err: ioErr}
		c.r = fr
		lerr := v.CreateHardlink(target, 2, "l3")
		c.r = fr.r
		c.Close()
		if !fr.fired {
			if lerr != nil {
				t.Fatalf("clean CreateHardlink failed: %v", lerr)
			}
			break
		}
		faulted++
		if !errors.Is(lerr, ioErr) {
			t.Errorf("read #%d of CreateHardlink: err = %v, want the injected fault", k, lerr)
		}
	}
	if faulted < 3 {
		t.Fatalf("only %d reads were exercised", faulted)
	}
}

// The CreateFile that promotes the FS-tree root from level 1 to level 2 scans
// the whole tree for its longest key/value and key count; a read fault in
// either scan must fail the call instead of stamping a short header.
func TestRootPromotionReportsEveryReadFault(t *testing.T) {
	ioErr := errors.New("injected container read fault")
	name := func(i int) string { return fmt.Sprintf("f_%04d.bin", i) }
	path := filepath.Join(t.TempDir(), "promo.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<26, "Promo"); err != nil {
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
	// Create files until the one that raises the root to level 2; the image
	// before that file is what the sweep reopens.
	last := -1
	for i := 0; i < 3000 && last < 0; i++ {
		if _, err := v.CreateFile(2, name(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
		if v.rootNode.level >= 2 {
			last = i
		}
	}
	c.Close()
	if last < 0 {
		t.Fatal("the root never reached level 2")
	}
	// Rebuild the image up to, but excluding, file `last`.
	base := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(base, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(base, 1<<26, "Promo"); err != nil {
		t.Fatal(err)
	}
	c, err = OpenContainerRW(base)
	if err != nil {
		t.Fatal(err)
	}
	v, err = c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < last; i++ {
		if _, err := v.CreateFile(2, name(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	faulted := 0
	p := filepath.Join(t.TempDir(), "run.apfs")
	// The promoting CreateFile reads thousands of nodes: every one of the
	// first reads, then a stride that still lands inside each tree scan.
	for k := 1; ; k++ {
		if k > 40 {
			k += 24
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := OpenContainerRW(p)
		if err != nil {
			t.Fatal(err)
		}
		v, err := c.OpenVolume(0)
		if err != nil {
			t.Fatal(err)
		}
		fr := &nthReadFault{r: c.r, n: k, err: ioErr}
		c.r = fr
		_, cerr := v.CreateFile(2, name(last), []byte("x"))
		c.r = fr.r
		c.Close()
		if !fr.fired {
			if cerr != nil {
				t.Fatalf("clean CreateFile failed: %v", cerr)
			}
			break
		}
		faulted++
		if !errors.Is(cerr, ioErr) {
			t.Errorf("read #%d of the promoting CreateFile: err = %v, want the injected fault", k, cerr)
		}
	}
	if faulted < 5 {
		t.Fatalf("only %d reads were exercised", faulted)
	}
}
