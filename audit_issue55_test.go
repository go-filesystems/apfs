package filesystem_apfs

import (
	"encoding/binary"
	"testing"
)

// xfieldBlob builds an xfield blob: [count, used][xfield_t...][data...]
// with each field's data placed at the given blob offsets.
func xfieldBlob(types []byte, sizes []uint16, offs []int, total int) []byte {
	b := make([]byte, total)
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(types)))
	for i := range types {
		b[4+4*i] = types[i]
		binary.LittleEndian.PutUint16(b[4+4*i+2:], sizes[i])
	}
	_ = offs
	return b
}

// #55: with an odd xfield count the two layouts disagree by 4 bytes; the
// decoder must return the plausible size whichever layout wrote it.
func TestIssue55DStreamOddXfieldCount(t *testing.T) {
	const wantSize, wantAlloc = 123457, 126976
	for _, tc := range []struct {
		name string
		at   int
	}{
		{"padded layout", 24},
		{"val-aligned layout", 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// count 3: NAME(3 bytes), DSTREAM(40), a trailing 8-byte field.
			b := xfieldBlob([]byte{0x04, 0x08, 0x02}, []uint16{3, 40, 8}, nil, 80)
			copy(b[16:], "ab\x00")
			binary.LittleEndian.PutUint64(b[tc.at:], wantSize)
			binary.LittleEndian.PutUint64(b[tc.at+8:], wantAlloc)
			if got := scanDStreamSize(b); got != wantSize {
				t.Fatalf("scanDStreamSize = %d, want %d", got, wantSize)
			}
		})
	}
}
