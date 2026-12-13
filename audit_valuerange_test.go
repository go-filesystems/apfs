package filesystem_apfs

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// A hostile kvloc offset or length on an inode's leaf entry: WriteFile must
// refuse and never panic slicing the leaf block in nodeValueRange.
func TestAuditWriteFileRefusesHostileValueRange(t *testing.T) {
	for name, patch := range map[string]func(e []byte){
		"len=0xFFFF": func(e []byte) { binary.LittleEndian.PutUint16(e[6:8], 0xFFFF) },
		"off=0xFFFE": func(e []byte) { binary.LittleEndian.PutUint16(e[4:6], 0xFFFE) },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "v.apfs")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := FormatContainer(path, 1<<23, "V"); err != nil {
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
			id, err := v.CreateFile(2, "victim", make([]byte, 4096))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Commit(); err != nil {
				t.Fatal(err)
			}
			c.Close()

			c, err = OpenContainer(path)
			if err != nil {
				t.Fatal(err)
			}
			v, err = c.OpenVolume(0)
			if err != nil {
				t.Fatal(err)
			}
			key := make([]byte, 8)
			binary.LittleEndian.PutUint64(key, id|(uint64(jTypeInode)<<60))
			paddr, leaf, idx, err := v.findFSTreeLeafForKey(key)
			c.Close()
			if err != nil {
				t.Fatal(err)
			}
			n, err := readBTreeNode(leaf)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			blk := b[paddr*4096 : paddr*4096+4096]
			eo := objPhysSize + btreeNodeHeaderSize + int(n.tableSpace.off) + idx*8
			patch(blk[eo : eo+8])
			sealBlock(blk)
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}

			c, err = OpenContainerRW(path)
			if err != nil {
				return // refused at open: nothing reaches the write path
			}
			defer c.Close()
			v, err = c.OpenVolume(0)
			if err != nil {
				return
			}
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("WriteFile panicked on a hostile kvloc: %v", r)
				}
			}()
			if err := v.WriteFile(Inode{ID: id}, nil); err == nil {
				t.Fatal("WriteFile accepted a value range outside the node")
			}
		})
	}
}
