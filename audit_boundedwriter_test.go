package filesystem_apfs

import (
	"errors"
	"testing"
)

type recordingWriter struct{ writes int }

func (r *recordingWriter) WriteAt(p []byte, off int64) (int, error) {
	r.writes++
	return len(p), nil
}

// Every container write goes through guardWriter: a write that ends past
// nx_block_count*blockSize, starts negative, or wraps is refused before it
// reaches the backend; the last in-container byte is still writable.
func TestAuditBoundedWriterFence(t *testing.T) {
	const bs = 4096
	c := &Container{sb: &nxSuperblockNative{blockSize: bs, blockCount: 66}}
	rec := &recordingWriter{}
	w := c.guardWriter(rec)

	if _, err := w.WriteAt(make([]byte, bs), 65*bs); err != nil {
		t.Fatalf("last block refused: %v", err)
	}
	if _, err := w.WriteAt(make([]byte, 1), 66*bs-1); err != nil {
		t.Fatalf("last byte refused: %v", err)
	}
	okWrites := rec.writes
	for _, tc := range []struct {
		name string
		off  int64
		n    int
	}{
		{"first byte past the end", 66 * bs, 1},
		{"straddling the end", 66*bs - 1, 2},
		{"far past the end", 1 << 40, bs},
		{"negative", -1, 1},
		{"wrapping", 1<<63 - 1, bs},
	} {
		if _, err := w.WriteAt(make([]byte, tc.n), tc.off); !errors.Is(err, ErrNoSpace) {
			t.Errorf("%s: err = %v, want ErrNoSpace", tc.name, err)
		}
	}
	if rec.writes != okWrites {
		t.Fatalf("%d refused writes reached the backend", rec.writes-okWrites)
	}
	if c.guardWriter(nil) != nil {
		t.Fatal("guardWriter(nil) must stay nil: a read-only container advertises no writes")
	}
}
