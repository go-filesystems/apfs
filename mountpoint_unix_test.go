//go:build !windows

package filesystem_apfs

import (
	"errors"
	"io/fs"
	"testing"
)

func TestPathIsMountpoint_Devices(t *testing.T) {
	old := statDev
	t.Cleanup(func() { statDev = old })
	errDenied := errors.New("permission denied")
	for _, tc := range []struct {
		name string
		dev  func(p string) (uint64, error)
		want bool
	}{
		{"same device as parent", func(string) (uint64, error) { return 7, nil }, false},
		{"other device than parent", func(p string) (uint64, error) {
			if p == "/m/mp" {
				return 8, nil
			}
			return 7, nil
		}, true},
		{"absent path", func(string) (uint64, error) { return 0, fs.ErrNotExist }, false},
		{"unreadable path counts as mounted", func(string) (uint64, error) { return 0, errDenied }, true},
		{"unreadable parent counts as mounted", func(p string) (uint64, error) {
			if p == "/m/mp" {
				return 7, nil
			}
			return 0, errDenied
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statDev = tc.dev
			if got := pathIsMountpoint("/m/mp"); got != tc.want {
				t.Fatalf("pathIsMountpoint = %v, want %v", got, tc.want)
			}
		})
	}
}
