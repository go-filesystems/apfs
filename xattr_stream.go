package filesystem_apfs

// xattr_stream.go adds a stream-mode xattr writer for payloads too
// large to fit inline in a J_XATTR_VAL. The on-disk shape per
// linux-apfs/apfs_raw.h::j_xattr_dstream:
//
//   J_XATTR_VAL:
//     uint16 flags         = XATTR_DATA_STREAM (0x01)
//     uint16 xdata_len     = 48
//     [j_xattr_dstream, 48 bytes]
//
//   j_xattr_dstream:
//     uint64 xattr_obj_id  (a fresh file-system object id, drawn from the
//                          volume's apfs_next_obj_id counter; the FS-tree
//                          carries J_FILE_EXTENT keyed under this id +
//                          J_DSTREAM_ID)
//     j_dstream (40 bytes):
//       uint64 size
//       uint64 alloced_size
//       uint64 default_crypto_id
//       uint64 total_bytes_written
//       uint64 total_bytes_read
//
// Plus separately: a J_FILE_EXTENT (oid=xattr_obj_id, logical=0,
// length=alloced_size, paddr=newPaddr) and a J_DSTREAM_ID (oid=xattr_obj_id).

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// SetXAttrStream sets (or replaces) a stream-mode extended attribute
// on the inode at `targetOID`. Use this for large xattr payloads
// (Time Machine's `com.apple.metadata:_kTimeMachineSnapshotMetadata`,
// quarantine attributes for big files, etc.) that don't fit inline
// in a single FS-tree leaf alongside the rest of the inode's records.
// The payload is written to a fresh extent at the volume's next free
// block; the extent + a J_DSTREAM_ID + a J_XATTR record (with the
// stream flag) are inserted into the FS-tree under a fresh
// `xattr_obj_id`.
//
// If a stream xattr with the same name already exists, the new payload
// is allocated, written and referenced first; the J_XATTR record is
// then replaced via upsert semantics, and only afterwards are the old
// J_FILE_EXTENT + J_DSTREAM_ID records (under the previous
// xattr_obj_id) removed and the old extent released (extent-ref
// record, bitmap, allocation count). A replace therefore needs room
// for the old AND the new payload at once: a refusal (ErrNoSpace) of the
// extent allocation, or of the first leaf split of a single-leaf tree, leaves
// the old xattr as it was. In a tree of three or more levels a refused split
// of an inner node can fail after its left half was written (a known gap of
// insertSiblingIntoParent, out of scope here), so no stronger promise is made
// there: the extent is then leaked, never freed under a live record. An
// existing embedded xattr of the same name is rejected — call
// SetXAttr (or delete first) for that case.
func (v *Volume) SetXAttrStream(targetOID uint64, name string, payload []byte) error {
	if err := checkObjID("inode id", targetOID); err != nil {
		return err
	}
	v.c.mu.Lock()
	defer v.c.mu.Unlock()
	if v.c.w == nil {
		return ErrReadOnly
	}
	if v.xidLimit != ^uint64(0) {
		return fmt.Errorf("apfs: SetXAttrStream on a snapshot view is not supported")
	}
	if err := v.checkSnapshotGuard(); err != nil {
		return err
	}
	if name == "" {
		return fmt.Errorf("apfs: SetXAttrStream: empty name")
	}
	if len(payload) == 0 {
		return fmt.Errorf("apfs: SetXAttrStream: empty payload (use SetXAttr instead)")
	}
	bs := v.physicalBlockSize()
	rootPaddr, err := paddrOfRoot(v)
	if err != nil {
		return err
	}
	leafXID := v.rootNode.hdr.xid
	if leafXID == 0 {
		leafXID = defaultFormatXID
	}

	// 1. xattr_obj_id is a file-system object id (it keys the J_FILE_EXTENT
	//    and J_DSTREAM_ID records), so it comes from the bounded per-volume
	//    counter (v.nextInodeOID), never from the container's unbounded
	//    virtual-oid pool. It is drawn once every lookup and validation has
	//    passed. The draw itself persists the counter into the APSB, so a
	//    refusal AFTER it (no space, a write error) leaves that one counter
	//    advanced; a refusal of the draw (ErrObjectIDSpace) and every
	//    validation refusal before it change nothing. The new id is above
	//    every id in the tree (nextInodeOID floors its cursor on all of them),
	//    so the new records never share a key with the old ones.
	//
	//    A replace inserts the new records, upserts the J_XATTR, and only then
	//    removes the old keys (step 4) and releases the old extent (step 5):
	//    the old xattr stays readable until the new one is complete.
	//    Failure states:
	//    - allocation refused: nothing changed (the counter draw above aside);
	//    - extent-ref or allocation-count step fails: the new extent is released
	//      again, its extent-ref record removed before its blocks are freed (a
	//      failure inside the bitmap update itself is a partial write, left as is);
	//    - an insert fails: the new records already in are taken out and, only if
	//      the J_XATTR is shown to be as before, the new extent is released;
	//      otherwise it is leaked;
	//    - removing the old keys fails: the new xattr is live, the old records
	//      are orphaned and the old extent is leaked;
	//    - step 5 fails: the old blocks stay allocated (a leak, never a dangling
	//      xattr).
	//    Blocks a record still references are never freed: leaking is the safe
	//    direction.
	var xattrObjID uint64

	// 0. Look up any existing xattr by (targetOID, name). If it's a
	//    stream xattr, schedule its storage for removal (old extent,
	//    extent-ref, J_FILE_EXTENT, J_DSTREAM_ID). The new J_XATTR
	//    under the same key will overwrite the old via upsert.
	var toRemoveKeys [][]byte
	var oldPhys, oldBlocks uint64
	var haveOld bool
	xKeyExisting := encodeXattrKey(targetOID, name)
	oldXVal, oldFound, lerr := v.lookupExisting(xKeyExisting)
	if lerr != nil {
		return fmt.Errorf("apfs: SetXAttrStream: lookup existing xattr: %w", lerr)
	}
	if oldFound {
		if len(oldXVal) < 4 {
			return fmt.Errorf("apfs: SetXAttrStream: existing xattr val too short")
		}
		oldFlags := binary.LittleEndian.Uint16(oldXVal[0:2])
		if oldFlags&xattrFlagDataStream == 0 {
			return fmt.Errorf("apfs: SetXAttrStream: %q already exists as an embedded xattr; delete it first", name)
		}
		if len(oldXVal) < 12 {
			return fmt.Errorf("apfs: SetXAttrStream: stream xattr val too short")
		}
		oldXattrObjID := binary.LittleEndian.Uint64(oldXVal[4:12])
		if err := checkImageObjID("old xattr stream object id", oldXattrObjID); err != nil {
			return err
		}
		// Find the old J_FILE_EXTENT under oldXattrObjID.
		oldExtKey := encodeFileExtentKey(oldXattrObjID, 0)
		_, oldExtVal, eerr := v.lookupFSTreeFirst(oldExtKey)
		if eerr != nil {
			return fmt.Errorf("apfs: SetXAttrStream: lookup old extent: %w", eerr)
		}
		oldExt, ok := decodeFileExtent(oldExtKey, oldExtVal)
		if !ok {
			return fmt.Errorf("apfs: SetXAttrStream: decode old extent")
		}
		oldPhys, oldBlocks, haveOld = oldExt.physBlock, (oldExt.length+bs-1)/bs, true
		var aerr error
		if xattrObjID, aerr = v.nextInodeOID(); aerr != nil {
			return aerr
		}
		toRemoveKeys = append(toRemoveKeys, oldExtKey, encodeDStreamIDKey(oldXattrObjID))
	} else {
		var aerr error
		if xattrObjID, aerr = v.nextInodeOID(); aerr != nil {
			return aerr
		}
	}

	// 2. Allocate + write the payload extent.
	extLen := uint64(len(payload))
	allocSize := ((extLen + bs - 1) / bs) * bs
	if allocSize == 0 {
		allocSize = bs
	}
	extBlocks := allocSize / bs
	firstBlock, err := v.nextFreeBlockN(extBlocks)
	if err != nil {
		return err
	}
	if v.allocCursor < firstBlock+extBlocks {
		v.allocCursor = firstBlock + extBlocks
	}
	if _, err := v.c.w.WriteAt(payload, int64(firstBlock*bs)); err != nil {
		return fmt.Errorf("apfs: SetXAttrStream: write payload: %w", err)
	}
	if err := v.c.markBlocksAllocated(firstBlock, extBlocks); err != nil {
		// Left as is: the bitmap, CIB and spaceman are written one after the
		// other, so a failure part-way is a partial write that freeing the
		// blocks again would double-count.
		return err
	}
	if err := v.appendExtentRefRecord(firstBlock, extBlocks, xattrObjID); err != nil {
		return errors.Join(err, v.releaseExtent(firstBlock, extBlocks, false))
	}
	if err := v.bumpFSAllocCount(int64(extBlocks)); err != nil {
		return errors.Join(err, v.releaseExtent(firstBlock, extBlocks, false))
	}

	// 3. Build the records:
	//    a) J_FILE_EXTENT under xattr_obj_id at logical=0
	//    b) J_DSTREAM_ID under xattr_obj_id (refcnt=1)
	//    c) J_XATTR under targetOID with the stream-flag value carrying
	//       j_xattr_dstream
	extKey := encodeFileExtentKey(xattrObjID, 0)
	extVal := encodeFileExtentValue(allocSize, firstBlock)
	dstreamIDKey := encodeDStreamIDKey(xattrObjID)
	dstreamIDVal := encodeDStreamIDValue(1)
	xKey := encodeXattrKey(targetOID, name)
	xVal := encodeXattrStreamValue(xattrObjID, extLen, allocSize)
	newRecords := []fsLeafKV{
		{key: extKey, val: extVal},
		{key: dstreamIDKey, val: dstreamIDVal},
		{key: xKey, val: xVal},
	}

	// 4. Insert into the FS-tree (single-leaf or multi-level), removing
	//    any stale old-storage keys collected in step 0.
	undone, err := v.writeStreamRecords(newRecords, toRemoveKeys, oldXVal, oldFound, rootPaddr, leafXID)
	if err != nil {
		if undone {
			// The tree holds none of the new records and still holds the old
			// ones: the new extent is unreferenced, so give it back.
			err = errors.Join(err, v.releaseExtent(firstBlock, extBlocks, true))
		}
		return err
	}

	// 5. The tree no longer references the old extent: release it (extent-ref
	//    record, bitmap, allocation count). A failure here leaves the old
	//    blocks allocated and unreferenced (a leak, never a dangling xattr).
	if haveOld {
		if err := v.releaseExtent(oldPhys, oldBlocks, true); err != nil {
			return fmt.Errorf("apfs: SetXAttrStream: release old extent at %d: %w", oldPhys, err)
		}
	}
	return nil
}

// releaseExtent gives an extent back: its extent-ref record is removed first
// and the blocks are freed (bitmap, spaceman, and the allocation count when
// counted) only once that record is gone. A failed removal may leave the
// record in place, and blocks that a record still references are never freed:
// the extent is leaked instead. A record that still has other references
// (a clone) keeps its blocks.
func (v *Volume) releaseExtent(first, blocks uint64, counted bool) error {
	freed, err := v.removeExtentRefRecord(first)
	if err != nil {
		return err
	}
	if !freed {
		return nil
	}
	if err := v.c.markBlocksFreed(first, blocks); err != nil {
		return err
	}
	if counted {
		return v.bumpFSAllocCount(-int64(blocks))
	}
	return nil
}

// writeStreamRecords upserts the new records and then removes the stale keys
// of the replaced stream, so the old xattr stays readable until the new one is
// complete. The new records carry a fresh object id (drawn above every id in
// the tree), so they never share a key with the stale ones. The J_XATTR record
// goes in last among the new ones: it is the one that switches the name from
// the old stream to the new.
//
// undone reports that, on an error, the tree is back to its state before the
// call (no new record in it, the old ones untouched), so the caller may release
// the new extent. It is false whenever that cannot be shown; the extent is then
// leaked rather than risk freeing blocks a record still references. A failure
// while the stale keys are removed leaves the new xattr live and the old
// records orphaned (undone is false).
func (v *Volume) writeStreamRecords(newRecords []fsLeafKV, toRemoveKeys [][]byte, oldXVal []byte, oldFound bool, rootPaddr, leafXID uint64) (undone bool, err error) {
	bs := v.physicalBlockSize()
	if v.rootNode.IsLeaf() {
		existing, err := readAllLeafEntries(v.rootNode, v.rootInfo)
		if err != nil {
			return true, err
		}
		all := filterOutKeys(append([]fsLeafKV(nil), existing...), toRemoveKeys)
		for _, ne := range newRecords {
			all = upsertEntry(all, ne.key, ne.val)
		}
		if leafFitsCheck(all, int(bs), true) {
			newLeaf, err := emitFSTreeLeafExplicit(all, int(bs), v.apsb.rootTreeOID, leafXID)
			if err != nil {
				return true, err
			}
			if _, err := v.c.w.WriteAt(newLeaf, int64(rootPaddr*bs)); err != nil {
				return false, err
			}
			return false, v.reloadRoot(rootPaddr)
		}
		if err := v.splitRootLeafAndWrite(all, rootPaddr, leafXID); err != nil {
			// The split writes the root last: a refusal before that leaves the
			// old leaf in place, which a fresh look at the tree shows.
			return v.splitRefusedUnchanged(newRecords, oldXVal, oldFound, rootPaddr), err
		}
		return false, nil
	}
	for i, rec := range newRecords {
		leafPaddr, leafOID, _, err := v.descendToLeafForKey(rec.key)
		if err == nil {
			err = v.modifyLeafAtPaddrAndInsert(leafPaddr, leafOID, leafXID, []fsLeafKV{rec}, rootPaddr)
		}
		if err != nil {
			return v.undoNewRecords(newRecords, i, oldXVal, oldFound, rootPaddr, leafXID), err
		}
	}
	for _, k := range toRemoveKeys {
		leafPaddr, leafOID, _, err := v.descendToLeafForKey(k)
		if err != nil {
			return false, fmt.Errorf("apfs: SetXAttrStream: descend old key: %w", err)
		}
		if err := v.removeKeyFromLeaf(leafPaddr, leafOID, leafXID, k); err != nil {
			return false, fmt.Errorf("apfs: SetXAttrStream: remove old key: %w", err)
		}
	}
	if !v.rootNode.IsLeaf() {
		if err := v.refreshRoot(rootPaddr); err != nil {
			return false, err
		}
	}
	return false, nil
}

// undoNewRecords backs out a failed insertion of the new records into a
// multi-level tree: the key-only records (everything but the trailing J_XATTR)
// are removed again, and the J_XATTR is checked to still hold what it held
// before. failed is the index of the record whose insertion failed. It reports
// whether the tree is back to its prior content; any doubt answers false.
func (v *Volume) undoNewRecords(newRecords []fsLeafKV, failed int, oldXVal []byte, oldFound bool, rootPaddr, leafXID uint64) bool {
	last := len(newRecords) - 1
	// The in-memory root may be stale: a root write that landed on disk but was
	// reported as failed (or whose reload failed) leaves it describing the tree
	// as it was. Descend from what the disk holds.
	if err := v.reloadRoot(rootPaddr); err != nil {
		return false
	}
	if failed == last {
		// The J_XATTR insertion itself failed and may have been applied all the
		// same (a write that landed but was reported as failed). Then the name
		// already switches to the new stream, whose records must stay: undo
		// nothing.
		if !v.xattrUnchanged(newRecords[last].key, oldXVal, oldFound) {
			return false
		}
	}
	for _, rec := range newRecords[:last] {
		if err := v.removeKeyByDescent(rec.key, leafXID); err != nil {
			return false
		}
	}
	if err := v.refreshRoot(rootPaddr); err != nil {
		return false
	}
	// Trust nothing but a fresh look: true only when no new record is left.
	return v.newRecordsAbsent(newRecords[:last])
}

// xattrUnchanged reports whether the J_XATTR record under key still holds what
// it held before the replace; any doubt (an unreadable lookup) answers false.
func (v *Volume) xattrUnchanged(key, oldXVal []byte, oldFound bool) bool {
	cur, found, err := v.lookupExisting(key)
	return err == nil && found == oldFound && bytes.Equal(cur, oldXVal)
}

// newRecordsAbsent reports whether none of the records is in the tree; any
// doubt (an unreadable lookup) answers false.
func (v *Volume) newRecordsAbsent(recs []fsLeafKV) bool {
	for _, rec := range recs {
		if _, found, err := v.lookupExisting(rec.key); err != nil || found {
			return false
		}
	}
	return true
}

// splitRefusedUnchanged reports, after splitRootLeafAndWrite failed, whether
// the tree provably holds none of the new records and the old J_XATTR: the
// root is re-read from disk (a split whose root write landed must not be
// mistaken for a refusal) and each new key is looked up.
func (v *Volume) splitRefusedUnchanged(newRecords []fsLeafKV, oldXVal []byte, oldFound bool, rootPaddr uint64) bool {
	if err := v.reloadRoot(rootPaddr); err != nil {
		return false
	}
	last := len(newRecords) - 1
	return v.newRecordsAbsent(newRecords[:last]) && v.xattrUnchanged(newRecords[last].key, oldXVal, oldFound)
}

// removeKeyByDescent finds the leaf holding key and removes the key from it.
// A failed descent is returned as it is: the removal is not attempted.
func (v *Volume) removeKeyByDescent(key []byte, leafXID uint64) error {
	leafPaddr, leafOID, _, err := v.descendToLeafForKey(key)
	if err == nil {
		err = v.removeKeyFromLeaf(leafPaddr, leafOID, leafXID, key)
	}
	return err
}

// encodeXattrStreamValue serialises a J_XATTR_VAL carrying a stream
// xattr's dstream descriptor (48 bytes): flags=XATTR_DATA_STREAM,
// xdata_len=48, then j_xattr_dstream{xattr_obj_id, j_dstream}.
func encodeXattrStreamValue(xattrObjID, size, allocSize uint64) []byte {
	const xdataLen = 48
	v := make([]byte, 4+xdataLen)
	binary.LittleEndian.PutUint16(v[0:2], xattrFlagDataStream)
	binary.LittleEndian.PutUint16(v[2:4], xdataLen)
	binary.LittleEndian.PutUint64(v[4:12], xattrObjID)
	// j_dstream (40 bytes):
	binary.LittleEndian.PutUint64(v[12:20], size)      // size
	binary.LittleEndian.PutUint64(v[20:28], allocSize) // alloced_size
	binary.LittleEndian.PutUint64(v[28:36], 0)         // default_crypto_id
	binary.LittleEndian.PutUint64(v[36:44], size)      // total_bytes_written
	binary.LittleEndian.PutUint64(v[44:52], 0)         // total_bytes_read
	return v
}
