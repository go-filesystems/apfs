package filesystem_apfs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The split-heavy write paths: each node split or promotion allocates blocks
// and rewrites several, and runs under an undo journal that reads the
// pre-image of every range it writes. These benchmarks time just the inserts;
// the volume is formatted outside the timer.

func benchFormat(b *testing.B) (*Container, *Volume) {
	b.Helper()
	path := filepath.Join(b.TempDir(), "bench.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		b.Fatal(err)
	}
	if err := FormatContainer(path, 1<<26, "ST"); err != nil {
		b.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		b.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		b.Fatal(err)
	}
	return c, v
}

// BenchmarkFSTreeSplitInsert creates 1200 files: the root leaf splits, then
// leaves split under a level-1 root, which is promoted to level 2.
func BenchmarkFSTreeSplitInsert(b *testing.B) {
	const files = 1200
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		c, v := benchFormat(b)
		b.StartTimer()
		for j := 0; j < files; j++ {
			if _, err := v.CreateFile(2, fmt.Sprintf("f%05d-%s", j, "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn"), []byte("x")); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		c.Close()
	}
}

// BenchmarkOMAPLevel2Upsert inserts 400 mappings into the volume OMAP with a
// three-entry internal root, so the OMAP promotes to level 2 and splits its
// level-1 nodes repeatedly.
func BenchmarkOMAPLevel2Upsert(b *testing.B) {
	old := omapInternalRootCap
	omapInternalRootCap = 3
	defer func() { omapInternalRootCap = old }()
	const mappings = 400
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		c, v := benchFormat(b)
		b.StartTimer()
		for j := 0; j < mappings; j++ {
			if err := v.upsertVolumeOMAPEntry(1<<40+uint64(j), 1, 7); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		c.Close()
	}
}
