package filesystem_apfs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// stubHdiutil replaces the hdiutil runner and the backoff for one test and
// returns the list of call counts / sleeps.
func stubHdiutil(t *testing.T, run func(call int) ([]byte, error)) (calls *int, sleeps *[]int) {
	t.Helper()
	oldRun, oldBackoff := hdiutilRun, hdiutilBackoff
	t.Cleanup(func() { hdiutilRun, hdiutilBackoff = oldRun, oldBackoff })
	calls, sleeps = new(int), new([]int)
	hdiutilRun = func(args ...string) ([]byte, error) {
		*calls++
		return run(*calls)
	}
	hdiutilBackoff = func(n int) { *sleeps = append(*sleeps, n) }
	return calls, sleeps
}

var errExit1 = errors.New("exit status 1")

func TestHdiutilCreate_BusyThenSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.dmg")
	calls, sleeps := stubHdiutil(t, func(call int) ([]byte, error) {
		if call == 1 {
			// A partial file left by the failed attempt must be gone
			// before the next one.
			if err := os.WriteFile(path, []byte("partial"), 0o600); err != nil {
				t.Fatal(err)
			}
			return []byte("hdiutil: create failed - Resource busy\n"), errExit1
		}
		if _, err := os.Stat(path); err == nil {
			t.Error("partial output file survived between attempts")
		}
		return []byte("created"), nil
	})
	out, err := hdiutilCreate(path, []string{"create"})
	if err != nil || string(out) != "created" {
		t.Fatalf("got %q, %v; want created, nil", out, err)
	}
	if *calls != 2 || len(*sleeps) != 1 {
		t.Fatalf("calls=%d sleeps=%v, want 2 calls and 1 sleep", *calls, *sleeps)
	}
}

func TestHdiutilCreate_AlwaysBusyReturnsLastErrorAfterBound(t *testing.T) {
	calls, sleeps := stubHdiutil(t, func(int) ([]byte, error) {
		return []byte("hdiutil: create failed - Resource busy"), errExit1
	})
	out, err := hdiutilCreate(filepath.Join(t.TempDir(), "x.dmg"), []string{"create"})
	if err == nil || string(out) != "hdiutil: create failed - Resource busy" {
		t.Fatalf("got %q, %v; want the busy error", out, err)
	}
	if *calls != hdiutilCreateAttempts {
		t.Fatalf("calls=%d, want %d", *calls, hdiutilCreateAttempts)
	}
	if len(*sleeps) != hdiutilCreateAttempts-1 {
		t.Fatalf("sleeps=%v, want %d (none after the last attempt)", *sleeps, hdiutilCreateAttempts-1)
	}
}

func TestHdiutilCreate_OtherErrorIsNotRetried(t *testing.T) {
	calls, sleeps := stubHdiutil(t, func(int) ([]byte, error) {
		return []byte("hdiutil: create failed - No space left on device"), errExit1
	})
	_, err := hdiutilCreate(filepath.Join(t.TempDir(), "x.dmg"), []string{"create"})
	if err == nil {
		t.Fatal("want the error")
	}
	if *calls != 1 || len(*sleeps) != 0 {
		t.Fatalf("calls=%d sleeps=%v, want exactly 1 attempt and no sleep", *calls, *sleeps)
	}
}

func TestHdiutilCreate_SuccessFirstTry(t *testing.T) {
	calls, _ := stubHdiutil(t, func(int) ([]byte, error) { return []byte("ok Resource busy in output"), nil })
	if _, err := hdiutilCreate(filepath.Join(t.TempDir(), "x.dmg"), nil); err != nil {
		t.Fatal(err)
	}
	if *calls != 1 {
		t.Fatalf("calls=%d, want 1", *calls)
	}
}
