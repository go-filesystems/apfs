package filesystem_apfs

import "fmt"

// checkExtentInContainer refuses a file extent whose on-disk record points
// outside the container. Extent records are attacker-controlled; the data
// writers (OverwriteFile, WriteFileInPlace) write at physBlock*bs, so each
// extent is checked, with overflow-checked arithmetic, before any byte is
// written.
func (c *Container) checkExtentInContainer(physBlock, length, bs uint64) error {
	blocks := length / bs
	if length%bs != 0 {
		blocks++
	}
	if !c.blockRangeInContainer(physBlock, blocks) {
		return fmt.Errorf("apfs: extent at block %d (%d bytes) lies outside the container: %w",
			physBlock, length, ErrNoSpace)
	}
	return nil
}
