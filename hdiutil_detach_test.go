package filesystem_apfs

import (
	"os"
	"strings"
	"testing"
)

const busyOut = "hdiutil: couldn't unmount \"disk9\" - Resource busy"

// stubDevExists pins devExists for one test.
func stubDevExists(t *testing.T, exists bool) {
	t.Helper()
	old := devExists
	t.Cleanup(func() { devExists = old })
	devExists = func(string) bool { return exists }
}

// stubDetach records every hdiutil argument list.
func stubDetach(t *testing.T, run func(call int) ([]byte, error)) (calls *[][]string, sleeps *[]int) {
	t.Helper()
	oldRun, oldBackoff := hdiutilRun, hdiutilBackoff
	t.Cleanup(func() { hdiutilRun, hdiutilBackoff = oldRun, oldBackoff })
	calls, sleeps = new([][]string), new([]int)
	hdiutilRun = func(args ...string) ([]byte, error) {
		*calls = append(*calls, args)
		return run(len(*calls))
	}
	hdiutilBackoff = func(n int) { *sleeps = append(*sleeps, n) }
	return calls, sleeps
}

func newMountDriver(t *testing.T) (*driver, string) {
	t.Helper()
	mp := t.TempDir()
	if err := os.WriteFile(mp+"/f", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &driver{dev: "/dev/disk9", mountpoint: mp}, mp
}

func TestDetach_SuccessFirstTime(t *testing.T) {
	stubDevExists(t, true)
	calls, sleeps := stubDetach(t, func(int) ([]byte, error) { return nil, nil })
	d, mp := newMountDriver(t)
	if err := os.Remove(mp + "/f"); err != nil { // a detached mountpoint is empty
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 || len(*sleeps) != 0 {
		t.Fatalf("calls=%v sleeps=%v, want one plain attempt", *calls, *sleeps)
	}
	if strings.Contains(strings.Join((*calls)[0], " "), "-force") {
		t.Fatalf("first attempt must not force: %v", (*calls)[0])
	}
	if _, err := os.Stat(mp); err == nil {
		t.Fatal("mountpoint must be removed after a successful detach")
	}
}

func TestDetach_BusyThenSuccess(t *testing.T) {
	stubDevExists(t, true)
	calls, sleeps := stubDetach(t, func(call int) ([]byte, error) {
		if call < 3 {
			return []byte(busyOut), errExit1
		}
		return nil, nil
	})
	d, _ := newMountDriver(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 3 || len(*sleeps) != 2 {
		t.Fatalf("calls=%d sleeps=%v, want 3 calls and 2 sleeps", len(*calls), *sleeps)
	}
}

func TestDetach_AlwaysBusyErrorsOutOfClose(t *testing.T) {
	stubDevExists(t, true)
	calls, sleeps := stubDetach(t, func(int) ([]byte, error) { return []byte(busyOut), errExit1 })
	d, mp := newMountDriver(t)
	err := d.Close()
	if err == nil || !strings.Contains(err.Error(), "/dev/disk9") {
		t.Fatalf("err=%v, want an error naming /dev/disk9", err)
	}
	if len(*calls) != hdiutilDetachAttempts || len(*sleeps) != hdiutilDetachAttempts-1 {
		t.Fatalf("calls=%d sleeps=%v, want %d calls", len(*calls), *sleeps, hdiutilDetachAttempts)
	}
	for i, c := range *calls {
		forced := strings.Contains(strings.Join(c, " "), "-force")
		if forced != (i == len(*calls)-1) {
			t.Fatalf("attempt %d args %v: -force must appear on the last attempt only", i+1, c)
		}
	}
	if _, serr := os.Stat(mp + "/f"); serr != nil {
		t.Fatal("mountpoint contents must survive a failed detach")
	}
	// A failed Close may be retried: the device is still attached.
	if err := d.Close(); err == nil {
		t.Fatal("second Close after a failure must try again and fail again")
	}
}

func TestDetach_OtherErrorReturnedAtOnce(t *testing.T) {
	stubDevExists(t, true)
	calls, sleeps := stubDetach(t, func(int) ([]byte, error) {
		return []byte("hdiutil: detach failed - No such file or directory"), errExit1
	})
	d, _ := newMountDriver(t)
	err := d.Close()
	if err == nil || !strings.Contains(err.Error(), "/dev/disk9") {
		t.Fatalf("err=%v, want an error naming the device", err)
	}
	if len(*calls) != 1 || len(*sleeps) != 0 {
		t.Fatalf("calls=%d sleeps=%v, want exactly one attempt", len(*calls), *sleeps)
	}
}

func TestDetach_DoubleCloseIsHarmless(t *testing.T) {
	stubDevExists(t, true)
	calls, _ := stubDetach(t, func(int) ([]byte, error) { return nil, nil })
	d, _ := newMountDriver(t)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("calls=%d, the second Close must not detach again", len(*calls))
	}
}

func TestDetach_GoneDeviceCountsAsDetached(t *testing.T) {
	stubDevExists(t, false)
	_, _ = stubDetach(t, func(int) ([]byte, error) { return []byte("no such device"), errExit1 })
	if err := hdiutilDetach("/dev/disk9"); err != nil {
		t.Fatalf("a vanished node is detached: %v", err)
	}
}
