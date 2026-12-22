package filesystem_apfs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fmtDmgStub wires FormatAppleDmg to fakes: create always succeeds, attach
// returns (mp, dev), diskutil answers through disk, and every detach goes to
// detach(call, args). It returns the diskutil and detach argument logs.
func fmtDmgStub(t *testing.T, mp, dev string, disk func(args []string) ([]byte, error), detach func(call int) ([]byte, error)) (diskCalls, detachCalls *[][]string) {
	t.Helper()
	oldAttach, oldDisk, oldRun, oldBackoff, oldExists := attachImage, diskutilRun, hdiutilRun, hdiutilBackoff, devExists
	t.Cleanup(func() {
		attachImage, diskutilRun, hdiutilRun, hdiutilBackoff, devExists = oldAttach, oldDisk, oldRun, oldBackoff, oldExists
	})
	diskCalls, detachCalls = new([][]string), new([][]string)
	attachImage = func(string) (string, string, error) { return mp, dev, nil }
	devExists = func(string) bool { return true }
	diskutilRun = func(args ...string) ([]byte, error) {
		*diskCalls = append(*diskCalls, args)
		return disk(args)
	}
	hdiutilRun = func(args ...string) ([]byte, error) {
		if args[0] == "create" {
			return []byte("created"), nil
		}
		*detachCalls = append(*detachCalls, args)
		return detach(len(*detachCalls))
	}
	hdiutilBackoff = func(int) {}
	return diskCalls, detachCalls
}

func noDiskutil(t *testing.T) func([]string) ([]byte, error) {
	return func(args []string) ([]byte, error) {
		t.Errorf("diskutil must not run: %v", args)
		return nil, errExit1
	}
}

func TestFormatAppleDmg_MountedImageDetachErrorIsReturned(t *testing.T) {
	mp := t.TempDir()
	if err := os.WriteFile(filepath.Join(mp, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, detached := fmtDmgStub(t, mp, "/dev/disk9", noDiskutil(t), func(int) ([]byte, error) { return []byte(busyOut), errExit1 })
	err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{})
	if err == nil || !strings.Contains(err.Error(), "/dev/disk9") {
		t.Fatalf("err=%v, want the detach error naming /dev/disk9", err)
	}
	if len(*detached) != hdiutilDetachAttempts {
		t.Fatalf("detach calls=%d, want %d", len(*detached), hdiutilDetachAttempts)
	}
	if _, serr := os.Stat(filepath.Join(mp, "f")); serr != nil {
		t.Fatal("a still-attached volume's files must not be removed")
	}
}

func TestFormatAppleDmg_MountedImageDetachSuccess(t *testing.T) {
	mp := t.TempDir()
	fmtDmgStub(t, mp, "/dev/disk9", noDiskutil(t), func(int) ([]byte, error) { return nil, nil })
	if err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mp); err == nil {
		t.Fatal("mountpoint must be removed after a successful detach")
	}
}

func TestFormatAppleDmg_NoDeviceIsAnError(t *testing.T) {
	fmtDmgStub(t, "", "", noDiskutil(t), func(int) ([]byte, error) { return nil, nil })
	if err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{}); err == nil {
		t.Fatal("want an error when attach reports neither mountpoint nor device")
	}
}

func TestFormatAppleDmg_EraseVolumeThenDetach(t *testing.T) {
	disk, detached := fmtDmgStub(t, "", "/dev/disk9", func([]string) ([]byte, error) { return nil, nil }, func(int) ([]byte, error) { return nil, nil })
	if err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{Label: "L"}); err != nil {
		t.Fatal(err)
	}
	if len(*disk) != 1 || (*disk)[0][0] != "eraseVolume" {
		t.Fatalf("diskutil calls=%v, want exactly one eraseVolume", *disk)
	}
	if len(*detached) != 1 || (*detached)[0][len((*detached)[0])-1] != "/dev/disk9" {
		t.Fatalf("detach calls=%v, want one detach of /dev/disk9", *detached)
	}
}

func TestFormatAppleDmg_EraseVolumeDetachErrorIsReturned(t *testing.T) {
	fmtDmgStub(t, "", "/dev/disk9", func([]string) ([]byte, error) { return nil, nil },
		func(int) ([]byte, error) {
			return []byte("hdiutil: detach failed - No such file or directory"), errExit1
		})
	err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{})
	if err == nil || !strings.Contains(err.Error(), "/dev/disk9") {
		t.Fatalf("err=%v, want the detach error naming /dev/disk9", err)
	}
}

func TestFormatAppleDmg_ContainerFallbackDetachesTheContainer(t *testing.T) {
	disk := func(args []string) ([]byte, error) {
		switch args[1] {
		case "createContainer":
			return []byte("Created /dev/disk12"), nil
		case "addVolume":
			return nil, nil
		}
		return nil, errExit1 // eraseVolume (args[0]) fails
	}
	diskCalls, detached := fmtDmgStub(t, "", "/dev/disk9", func(a []string) ([]byte, error) {
		if a[0] == "eraseVolume" {
			return []byte("fail"), errExit1
		}
		return disk(a)
	}, func(int) ([]byte, error) { return nil, nil })
	if err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{}); err != nil {
		t.Fatal(err)
	}
	if len(*diskCalls) != 3 {
		t.Fatalf("diskutil calls=%v, want eraseVolume, createContainer, addVolume", *diskCalls)
	}
	if len(*detached) != 1 || (*detached)[0][len((*detached)[0])-1] != "/dev/disk12" {
		t.Fatalf("detach calls=%v, want one detach of /dev/disk12", *detached)
	}
}

func TestFormatAppleDmg_ContainerFallbackDetachErrorIsReturned(t *testing.T) {
	fmtDmgStub(t, "", "/dev/disk9", func(a []string) ([]byte, error) {
		if a[0] == "eraseVolume" {
			return []byte("fail"), errExit1
		}
		return []byte("/dev/disk12"), nil
	}, func(int) ([]byte, error) { return []byte("hdiutil: detach failed - other"), errExit1 })
	err := FormatAppleDmg(filepath.Join(t.TempDir(), "x.dmg"), 1<<20, FormatConfig{})
	if err == nil || !strings.Contains(err.Error(), "/dev/disk12") {
		t.Fatalf("err=%v, want the detach error naming /dev/disk12", err)
	}
}

func TestDriverClose_NotMountModeDoesNotDetach(t *testing.T) {
	_, detached := stubDetach(t, func(int) ([]byte, error) { return nil, nil })
	d := &driver{dev: "/dev/disk9"} // no mountpoint: not opened through hdiutil
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if len(*detached) != 0 {
		t.Fatalf("detach calls=%v, a non-mount driver must not detach", *detached)
	}
}
