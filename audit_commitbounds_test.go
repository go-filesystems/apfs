package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// hostileDescImage formats an 8 MiB container whose superblock claims a huge
// block count and a descriptor area far past the end of the image.
func hostileDescImage(t *testing.T) (string, []byte) {
	t.Helper()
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
	binary.LittleEndian.PutUint64(blk[40:48], 1<<40)
	binary.LittleEndian.PutUint64(blk[104:112], 1<<28) // nx_xp_desc_base
	sealBlock(blk)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, raw
}

// Resize and AddVolume rewrite the descriptor-area superblock copy at an
// address taken from the superblock: it must not leave the container.
func TestAuditResizeAndAddVolumeRefuseDescOutsideContainer(t *testing.T) {
	defer auditNoPanic(t)
	t.Run("addvolume", func(t *testing.T) {
		path, raw := hostileDescImage(t)
		c, err := OpenContainerRW(path)
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := c.AddVolume("X"); err == nil {
			t.Error("AddVolume accepted a descriptor area outside the container")
		}
		if st, _ := os.Stat(path); st.Size() > int64(len(raw)) {
			t.Errorf("image grew to %d", st.Size())
		}
	})
	t.Run("resize", func(t *testing.T) {
		path, raw := hostileDescImage(t)
		c, err := OpenContainerRW(path)
		if err != nil {
			return
		}
		defer c.Close()
		if err := c.Resize(1 << 22); err == nil {
			t.Error("Resize accepted a descriptor area outside the container")
		}
		if st, _ := os.Stat(path); st.Size() > int64(len(raw)) {
			t.Errorf("image grew to %d", st.Size())
		}
	})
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
