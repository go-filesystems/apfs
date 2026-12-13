package filesystem_apfs

import (
	"os"
	"path/filepath"
	"testing"
)

// OpenFromBlockDevice hides the device behind blockRWBackend; the container's
// write bound must still be the device's real size, not the image's own
// nx_block_count (a hostile image claiming 2^21 blocks grew an 8 MiB file to
// 4 GiB before blockRWBackend reported its size).
func TestAuditBlockDeviceBackendBoundsByDeviceSize(t *testing.T) {
	const bs = 4096
	path := filepath.Join(t.TempDir(), "dev.img")
	if err := os.WriteFile(path, make([]byte, 8<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	b := &blockRWBackend{rw: f}
	if got := b.Size(); got != 8<<20 {
		t.Fatalf("Size() = %d, want %d", got, 8<<20)
	}
	c := &Container{
		sb: &nxSuperblockNative{blockSize: bs, blockCount: 1 << 21},
		r:  b,
	}
	if got, want := c.blockLimit(), uint64(8<<20/bs); got != want {
		t.Fatalf("blockLimit = %d, want %d (capped by the device, not nx_block_count)", got, want)
	}
	w := c.guardWriter(b)
	if _, err := w.WriteAt([]byte{1}, 8<<20); err == nil {
		t.Fatal("write past the device end was accepted")
	}
	if st, _ := os.Stat(path); st.Size() != 8<<20 {
		t.Fatalf("device grew to %d", st.Size())
	}
}
