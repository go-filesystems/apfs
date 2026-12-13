package filesystem_apfs

import "fmt"

// boundedWriter is the single choke point for every container write. Block
// addresses in the writers come from the image (B-tree node pointers,
// spaceman and omap addresses, volume superblocks), so each one is
// attacker-controlled; a write is refused unless it lies wholly inside the
// container as Container.blockLimit measures it (nx_block_count capped by
// the backing store's size and by int64 arithmetic).
type boundedWriter struct {
	c *Container
	w containerWriter
}

// guardWriter wraps w so every write through it is bounded; a nil w stays
// nil (read-only container).
func (c *Container) guardWriter(w containerWriter) containerWriter {
	if w == nil {
		return nil
	}
	return &boundedWriter{c: c, w: w}
}

func (b *boundedWriter) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("apfs: write at negative offset %d: %w", off, ErrNoSpace)
	}
	if b.c.sb != nil && b.c.sb.blockSize != 0 {
		limitBytes := b.c.blockLimit() * uint64(b.c.sb.blockSize)
		end := uint64(off) + uint64(len(p))
		if end < uint64(off) || end > limitBytes {
			return 0, fmt.Errorf("apfs: write of %d bytes at offset %d lies outside the container (%d bytes): %w",
				len(p), off, limitBytes, ErrNoSpace)
		}
	}
	return b.w.WriteAt(p, off)
}
