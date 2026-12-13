package filesystem_apfs

import (
	"encoding/binary"
	"fmt"
)

// patchDStreamSizes stores size, alloced_size and total_bytes_written into the
// J_DSTREAM at val[base+rel:]. The three stores reach +32 inside the dstream;
// a shortened value must not let them spill over the next bytes of the leaf.
func patchDStreamSizes(val []byte, inodeBaseLen, xfieldRel int, size, alloced uint64) error {
	if xfieldRel < 0 || inodeBaseLen+xfieldRel+32 > len(val) {
		return fmt.Errorf("J_DSTREAM xfield truncated")
	}
	o := inodeBaseLen + xfieldRel
	binary.LittleEndian.PutUint64(val[o:o+8], size)
	binary.LittleEndian.PutUint64(val[o+8:o+16], alloced)
	binary.LittleEndian.PutUint64(val[o+24:o+32], size)
	return nil
}

// refuseMoveIntoSelf walks the parent_id chain from newParentOID up to the
// root and refuses when it meets dirID (the directory being renamed), i.e.
// when the destination parent is the directory itself or lies inside it.
// The walk is bounded so a corrupt parent cycle cannot loop forever.
func (v *Volume) refuseMoveIntoSelf(dirID, newParentOID uint64) error {
	cur := newParentOID
	for i := 0; i < 4096; i++ {
		if cur == dirID {
			return fmt.Errorf("apfs: Rename: cannot move directory %d into itself or its own subtree", dirID)
		}
		// The root's parent id (1) has no inode: the lookup fails and the
		// walk ends there.
		_, val, err := v.lookupFSTreeFirst(encodeInodeKey(cur))
		if err != nil || len(val) < 8 {
			return nil
		}
		cur = binary.LittleEndian.Uint64(val[0:8])
	}
	return fmt.Errorf("apfs: Rename: parent chain of %d too deep or cyclic", newParentOID)
}

// checkRenameInode validates the source inode of a Rename. The 32-bit field
// at offset 56 is a union: nlink for a non-directory, nchildren for a
// directory; only the former is a link count, so only non-directories are
// required to have nlink == 1.
func checkRenameInode(fileID uint64, inodeVal []byte) error {
	if len(inodeVal) < 82 {
		return fmt.Errorf("apfs: Rename: inode val too short for mode")
	}
	if binary.LittleEndian.Uint16(inodeVal[80:82])&0xF000 == 0x4000 {
		return nil
	}
	nlink := binary.LittleEndian.Uint32(inodeVal[56:60])
	if nlink != 1 {
		return fmt.Errorf("apfs: Rename: inode %d has nlink=%d (only nlink=1 supported)", fileID, nlink)
	}
	return nil
}
