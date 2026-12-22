//go:build darwin && darwin_compat

package filesystem_apfs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCompatFDE_FormatContainerEncrypted_HdiutilAttach is the F-2
// smoke test against Apple's tooling: produce an encrypted container
// via FormatContainerEncrypted, then `hdiutil attach -stdinpass` it
// and observe whether macOS accepts the bytes. The test does NOT
// require the volume to mount under /Volumes (apfs.kext's auto-mount
// path is its own iteration — see N-6 / D-9 notes); it just verifies
// hdiutil attach treats the bytes as a valid encrypted APFS container.
//
// Expected outcome on this iteration: hdiutil might still reject for
// reasons beyond the keybag + volume-metadata XTS layer (e.g. apfs
// container metadata fields hdiutil double-checks against the
// encrypted volume's APSB). When that happens the test logs the
// hdiutil output and SKIPS — the failure mode is a roadmap signal,
// not a regression. On a lane that sets APFS_REQUIRE_HDIUTIL (CI's darwin
// job) the same rejection, or a hang, FAILS instead (skipUnlessJudging).
func TestCompatFDE_FormatContainerEncrypted_HdiutilAttach(t *testing.T) {
	requireTool(t, "hdiutil")
	const sizeBytes = int64(16 << 20) // 16 MiB
	const passphrase = "FormatEnc-darwin-test-pass"
	dir := t.TempDir()
	path := filepath.Join(dir, "ours-enc.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainerEncrypted(path, sizeBytes, "EncTest", []byte(passphrase)); err != nil {
		t.Fatalf("FormatContainerEncrypted: %v", err)
	}

	cmd := exec.Command("hdiutil", "attach",
		"-nomount", "-noverify",
		"-imagekey", "diskimage-class=CRawDiskImage",
		"-stdinpass",
		path,
	)
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	cmd.Env = append(os.Environ(), "DYLD_INSERT_LIBRARIES=") // strip injected libs
	doneCh := make(chan struct {
		out []byte
		err error
	}, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		doneCh <- struct {
			out []byte
			err error
		}{out, err}
	}()

	select {
	case res := <-doneCh:
		if res.err != nil {
			// Capture for diagnosis. Off the CI lane this is a probe of
			// how far hdiutil gets and skips; under APFS_REQUIRE_HDIUTIL
			// skipUnlessJudging fails the test.
			t.Logf("hdiutil attach -stdinpass rejected our encrypted container:\n%s", res.out)
			skipUnlessJudging(t, "F-2: hdiutil rejection captured (expected for the current iteration)")
			return
		}
		t.Logf("hdiutil attach succeeded:\n%s", res.out)
		// Parse out the synthesized container device.
		dev := parseHdiutilAttachContainer(t, res.out)
		if dev == "" {
			t.Fatal("hdiutil attached but no Apple_APFS device line in output")
		}
		// Always detach at the end so we don't leak the loopback.
		t.Cleanup(func() { detachOrFail(t, dev) })

		// Probe how far apfs.kext gets: does it auto-synthesize the
		// inner volume slice (devSs1)? Does mount_apfs accept the
		// encrypted volume? Each step is logged but not asserted —
		// the key F-2 win is hdiutil-attach-accepts-our-container,
		// achieved above.
		// Probe what the kext sees inside our container.
		if listOut, err := exec.Command("diskutil", "apfs", "list", dev).CombinedOutput(); err == nil {
			t.Logf("diskutil apfs list %s:\n%s", dev, listOut)
		} else {
			t.Logf("diskutil apfs list %s: %v\n%s", dev, err, listOut)
		}
		// What devices were synthesized?
		if listOut, err := exec.Command("diskutil", "list", dev).CombinedOutput(); err == nil {
			t.Logf("diskutil list %s:\n%s", dev, listOut)
		}

		volDev := dev + "s1"
		mp := filepath.Join(t.TempDir(), "mnt")
		if err := os.MkdirAll(mp, 0o700); err != nil {
			t.Fatal(err)
		}
		mountOut, mountErr := exec.Command("mount_apfs", "-o", "perm",
			volDev, mp).CombinedOutput()
		if mountErr != nil {
			t.Logf("mount_apfs %s → %v\n%s", volDev, mountErr, mountOut)
			t.Log("F-2 smoke test: hdiutil attach OK, mount_apfs not yet (next iteration target)")
			return
		}
		t.Logf("mount_apfs succeeded — volume mounted at %s", mp)
		exec.Command("diskutil", "unmount", mp).Run()
	case <-time.After(15 * time.Second):
		// Hung on stdin or the password prompt. Without this case a hang
		// blocks until the package alarm (25 min on CI) and loses every
		// later result.
		_ = cmd.Process.Kill()
		skipUnlessJudging(t, "F-2: hdiutil attach -stdinpass timed out")
	}
}

// TestCompatFDE_FormatContainerEncryptedGPT_HdiutilAttach exercises
// the GPT-wrapped variant of FormatContainerEncrypted. With the
// Apple_APFS partition type GUID in the GPT, hdiutil + apfs.kext bind
// the synthesised container as the partition's physical store and
// (hopefully) auto-synthesise the volume slice device, which the
// raw-image variant cannot do for encrypted containers.
func TestCompatFDE_FormatContainerEncryptedGPT_HdiutilAttach(t *testing.T) {
	requireTool(t, "hdiutil")
	const totalSize = int64(32 << 20) // 32 MiB — leaves ~30 MiB for APFS after GPT
	const passphrase = "FormatEncGPT-darwin-test-pass"
	dir := t.TempDir()
	path := filepath.Join(dir, "ours-enc-gpt.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainerEncryptedGPT(path, totalSize, "EncGPT", []byte(passphrase)); err != nil {
		t.Fatalf("FormatContainerEncryptedGPT: %v", err)
	}

	cmd := exec.Command("hdiutil", "attach",
		"-nomount", "-noverify",
		"-imagekey", "diskimage-class=CRawDiskImage",
		"-stdinpass",
		path,
	)
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	doneCh := make(chan struct {
		out []byte
		err error
	}, 1)
	go func() {
		out, err := cmd.CombinedOutput()
		doneCh <- struct {
			out []byte
			err error
		}{out, err}
	}()
	select {
	case res := <-doneCh:
		if res.err != nil {
			t.Logf("hdiutil attach (GPT-wrapped encrypted): %v\n%s", res.err, res.out)
			skipUnlessJudging(t, "F-2 GPT smoke test: hdiutil rejection captured")
			return
		}
		t.Logf("hdiutil attach (GPT-wrapped encrypted) output:\n%s", res.out)
		dev := parseHdiutilAttachContainer(t, res.out)
		if dev == "" {
			t.Fatal("no Apple_APFS_Container_Scheme device synthesised")
		}
		t.Cleanup(func() { detachOrFail(t, dev) })
		// Probe diskutil's view.
		if listOut, _ := exec.Command("diskutil", "apfs", "list", dev).CombinedOutput(); len(listOut) > 0 {
			t.Logf("diskutil apfs list %s:\n%s", dev, listOut)
		}
		if listOut, _ := exec.Command("diskutil", "list", dev).CombinedOutput(); len(listOut) > 0 {
			t.Logf("diskutil list %s:\n%s", dev, listOut)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		skipUnlessJudging(t, "F-2 GPT smoke test: hdiutil attach -stdinpass timed out")
	}
}

// skipUnlessJudging skips with msg, except on a lane that promised hdiutil
// works (APFS_REQUIRE_HDIUTIL set, see mustJudge): there an hdiutil rejection
// or hang is a failure of this package written as a skip, so it fails.
func skipUnlessJudging(t *testing.T, msg string) {
	t.Helper()
	if mustJudge() {
		t.Fatalf("APFS_REQUIRE_HDIUTIL is set but: %s", msg)
	}
	t.Skip(msg)
}
