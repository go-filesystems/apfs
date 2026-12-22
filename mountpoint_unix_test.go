//go:build !windows

package filesystem_apfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

type noSysInfo struct{ os.FileInfo }

func (noSysInfo) Sys() any { return nil }

func TestStatDev_RealAndMissing(t *testing.T) {
	dir := t.TempDir()
	if _, err := statDev(dir); err != nil {
		t.Fatalf("statDev(existing) = %v", err)
	}
	_, err := statDev(filepath.Join(dir, "absent"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("statDev(absent) = %v, want ErrNotExist", err)
	}
}

func TestDevOf_NoStatT(t *testing.T) {
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := devOf(noSysInfo{fi}); err == nil {
		t.Fatal("devOf without Stat_t succeeded, want an error")
	}
	if _, err := devOf(fi); err != nil {
		t.Fatalf("devOf(real) = %v", err)
	}
}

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
				return 0, nil // equals what an ignored parent error would leave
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
