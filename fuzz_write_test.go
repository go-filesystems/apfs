package filesystem_apfs

// Fuzz target over the WRITE path. The input is a small structured patch
// applied to a freshly formatted container (which one-block metadata is
// then re-sealed with a valid Fletcher-64 checksum so the patch reaches
// the write path rather than being refused by the checksum), followed by
// CreateFile / DeleteFile / Commit. Pass criteria: no panic, and the image
// never grows past its formatted size (no write outside the container).

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

const fuzzWriteImageSize = 1 << 20

func fuzzWriteSeedImage(tb testing.TB) []byte {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "seed.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		tb.Fatal(err)
	}
	if err := FormatContainer(path, fuzzWriteImageSize, "FuzzW"); err != nil {
		tb.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func FuzzWritePath(f *testing.F) {
	seed := fuzzWriteSeedImage(f)
	// block, offset, value, payload
	f.Add(uint32(0), uint16(0), uint64(0), []byte("hello"))
	f.Add(uint32(0), uint16(104), uint64(1<<40), []byte("x")) // nx_block_count
	f.Add(uint32(0), uint16(104), uint64(0xFFFFFFFFFFFFFFFF), []byte("x"))
	f.Add(uint32(0), uint16(112), uint64(0xFFFFFFFF), []byte("x")) // checkpoint areas
	f.Add(uint32(0), uint16(120), uint64(0xFFFFFFFF), []byte("x"))
	f.Add(uint32(0), uint16(104), uint64(8), make([]byte, 8192)) // tiny container
	for blk := uint32(1); blk < 20; blk++ {
		f.Add(blk, uint16(40), uint64(1<<40), []byte("payload"))
		f.Add(blk, uint16(56), uint64(0xFFFFFFFF), []byte("payload"))
		f.Add(blk, uint16(100), uint64(0xFFFFFFFFFFFFFFFF), []byte("payload"))
	}

	f.Fuzz(func(t *testing.T, blk uint32, off uint16, val uint64, payload []byte) {
		if len(payload) > 1<<16 {
			payload = payload[:1<<16]
		}
		img := append([]byte(nil), seed...)
		nblocks := uint32(len(img) / 4096)
		if blk >= nblocks || int(off)+8 > 4096 {
			return
		}
		b := img[int(blk)*4096 : int(blk+1)*4096]
		binary.LittleEndian.PutUint64(b[off:off+8], val)
		sealBlock(b)
		path := filepath.Join(t.TempDir(), "w.apfs")
		if err := os.WriteFile(path, img, 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := OpenContainerRW(path)
		if err != nil {
			return
		}
		if v, err := c.OpenVolume(0); err == nil {
			if _, err := v.CreateFile(2, "f.bin", payload); err == nil {
				_ = v.DeleteFile(2, "f.bin")
			}
			_ = c.Commit()
		}
		_ = c.Close()
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Size() > int64(len(img)) {
			t.Fatalf("image grew from %d to %d bytes: write outside the container", len(img), st.Size())
		}
	})
}
