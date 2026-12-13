package filesystem_apfs

import "testing"

// sm_cib_addr_offset comes from the image; the bound must hold on 32-bit
// builds too, where int(0xFFFFFFFC)+8 wraps negative.
func TestAuditSpacemanAddrOffsetBound(t *testing.T) {
	for _, tc := range []struct {
		off  uint32
		n    int
		want bool
	}{
		{0, 4096, false},
		{0x60, 4096, true},
		{4096 - 8, 4096, true},
		{4096 - 7, 4096, false},
		{0xFFFFFFFC, 4096, false},
		{0xFFFFFFFF, 4096, false},
	} {
		if got := spacemanAddrOffsetOK(tc.off, tc.n); got != tc.want {
			t.Errorf("spacemanAddrOffsetOK(%#x, %d) = %v, want %v", tc.off, tc.n, got, tc.want)
		}
	}
}
