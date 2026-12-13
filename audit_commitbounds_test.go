package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Resize rewrites the descriptor-area superblock copy at an address taken
// from the superblock without reading it first: it must not leave the
// container. The open-time check is bypassed by changing the loaded value, as
// a nx_block_count of 0 or a huge one would.
func TestAuditResizeRefusesDescOutsideContainer(t *testing.T) {
	defer auditNoPanic(t)
	path := filepath.Join(t.TempDir(), "w.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "W"); err != nil {
		t.Fatal(err)
	}
	st0, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.sb.xpDescBase = 1 << 28
	if err := c.Resize(1 << 24); !errors.Is(err, ErrNoSpace) { // grow: reaches the write
		t.Errorf("Resize with a descriptor area outside the container: got %v, want ErrNoSpace", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > st0.Size() {
		t.Errorf("image grew to %d from %d", st.Size(), st0.Size())
	}
}

// Commit writes the checkpoint at addresses read from the superblock. A
// hostile nx_block_count (huge, or zero which disables the open-time check)
// must not let it write past the container.
func TestAuditCommitRefusesCheckpointOutsideContainer(t *testing.T) {
	defer auditNoPanic(t)
	for _, tc := range []struct {
		name       string
		blockCount uint64
		dataBase   uint64
	}{
		{"huge-count", 1 << 40, 1 << 28},
		{"zero-count", 0, 1 << 28},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "w.apfs")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := FormatContainer(path, 1<<23, "W"); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			blk := raw[:4096]
			binary.LittleEndian.PutUint64(blk[40:48], tc.blockCount)
			binary.LittleEndian.PutUint64(blk[120:128], tc.dataBase)
			sealBlock(blk)
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := OpenContainerRW(path)
			if err != nil {
				return // refused at open: also safe
			}
			defer c.Close()
			cerr := c.Commit()
			st, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if st.Size() > int64(len(raw)) {
				t.Errorf("Commit wrote past the image: size %d > %d", st.Size(), len(raw))
			}
			if cerr == nil {
				t.Error("Commit accepted a checkpoint outside the container")
			} else if !errors.Is(cerr, ErrNoSpace) {
				t.Logf("Commit refused with %v", cerr)
			}
		})
	}
}
