package filesystem_apfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A GPT-wrapped image is read through an offsetReader. It must report the
// partition length (so blockLimit bounds writes by the partition, not by a
// hostile nx_block_count) and its writer must refuse a write outside it.
func TestAuditOffsetWriterFencedInPartition(t *testing.T) {
	defer auditNoPanic(t)
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "g.img"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	or := &offsetReader{inner: f, offset: 4096, length: 8192}
	w := &offsetWriter{offsetReader: or, innerW: f}
	if got := (&Container{r: w}).imageSize(); got != 8192 {
		t.Errorf("imageSize through the partition = %d, want 8192", got)
	}
	if _, err := w.WriteAt(make([]byte, 4096), 4096); err != nil {
		t.Errorf("write inside the partition refused: %v", err)
	}
	for _, off := range []int64{8192, 1 << 40, -1, 4097} {
		if _, err := w.WriteAt(make([]byte, 4096), off); !errors.Is(err, ErrNoSpace) {
			t.Errorf("write at %d outside the partition: got %v, want ErrNoSpace", off, err)
		}
	}
}

// blockLimit must keep block*blockSize inside int64 even for a hostile
// nx_block_count on a backing store whose size is unknown.
func TestAuditBlockLimitNoInt64Wrap(t *testing.T) {
	defer auditNoPanic(t)
	c := &Container{sb: &nxSuperblockNative{}}
	c.sb.blockSize = 4096
	c.sb.blockCount = 1 << 62
	if c.blockRangeInContainer(1<<52, 1) {
		t.Error("a block whose byte address wraps int64 was accepted")
	}
	if !c.blockRangeInContainer(10, 1) {
		t.Error("a block well inside the limit was refused")
	}
}

// A container with no block size has no blocks: blockLimit must say 0, not
// divide by zero.
func TestAuditBlockLimitZeroBlockSize(t *testing.T) {
	defer auditNoPanic(t)
	c := &Container{sb: &nxSuperblockNative{}}
	c.sb.blockCount = 1 << 20
	if got := c.blockLimit(); got != 0 {
		t.Errorf("blockLimit with blockSize 0 = %d, want 0", got)
	}
	if c.blockRangeInContainer(0, 1) {
		t.Error("a block was accepted in a container with no block size")
	}
}

// AddVolume writes six metadata blocks at an address found by the free-block
// search, which starts from on-disk chunk addresses: it must refuse before
// marking or writing anything when they do not fit in the container.
func TestAuditAddVolumeRefusesOutsideContainer(t *testing.T) {
	defer auditNoPanic(t)
	path := filepath.Join(t.TempDir(), "w.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "W"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.sb.blockCount = formatMetadataBlocks + 2
	if _, err := c.AddVolume("X"); !errors.Is(err, ErrNoSpace) {
		t.Errorf("AddVolume with no room: got %v, want ErrNoSpace", err)
	}
}
