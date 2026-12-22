package filesystem_apfs

// apfs.go — top-level entry points for the APFS filesystem package.
// `Open`, `OpenWithKeys`, and `Format` wrap the real-APFS
// `*Container` + `*Volume` API via the `driver` adapter in
// driver.go. On macOS, `Open`/`OpenWithKeys` fall back to
// `hdiutil attach` when the file is not a parseable real APFS
// container, so arbitrary Apple-produced DMGs are still readable.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	filesystem "github.com/go-filesystems/interface"
)

// ErrNoHeader is returned by Open when the file is neither a real
// APFS container nor (on darwin) a hdiutil-mountable image.
var ErrNoHeader = errors.New("apfs: no header")

// FormatConfig configures Format. The Encryption field accepts an
// `*FDEConfig` to produce a FileVault-encrypted APFS container.
type FormatConfig struct {
	Label      string
	Encryption *FDEConfig
}

// FDEConfig holds the passphrase for FileVault-encrypted format.
type FDEConfig struct {
	Passphrase string
}

// Format creates a fresh APFS container at `path` and returns a
// filesystem.Filesystem wrapping its first volume. The file is
// auto-created if missing. For encrypted containers, populate
// cfg.Encryption with the passphrase.
func Format(path string, sizeBytes int64, cfg FormatConfig) (filesystem.Filesystem, error) {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return nil, fmt.Errorf("apfs: create %s: %w", path, err)
		}
	} else if err != nil {
		return nil, err
	}
	label := cfg.Label
	if label == "" {
		label = "APFS"
	}
	if cfg.Encryption != nil {
		if err := FormatContainerEncrypted(path, sizeBytes, label, []byte(cfg.Encryption.Passphrase)); err != nil {
			return nil, err
		}
		return openContainerAsFilesystem(path, []byte(cfg.Encryption.Passphrase))
	}
	if err := FormatContainer(path, sizeBytes, label); err != nil {
		return nil, err
	}
	return openContainerAsFilesystem(path, nil)
}

// Open opens an existing APFS container at `path`. Resolution order:
//
//  1. Try real APFS (pure Go, all platforms).
//  2. Try FileVault-encrypted real APFS (requires a passphrase, see
//     OpenWithKeys for that variant).
//  3. On darwin: hdiutil-mount the image and proxy operations to
//     the mountpoint.
//
// Returns ErrNoHeader when nothing matches.
//
// The partIndex parameter is accepted for API compatibility but
// currently ignored (the pure-Go reader uses the container's first
// volume; GPT-partitioned images are handled transparently by
// OpenContainerAuto in fs.go).
func Open(imagePath string, partIndex int) (filesystem.Filesystem, error) {
	return OpenWithOptions(imagePath, partIndex, Options{})
}

// OpenWithOptions is Open with Options (see Options.IgnoreChecksums). A
// container that fails its object checksums is refused with a *ChecksumError
// (errors.As, or errors.Is(err, ErrChecksum)); the darwin hdiutil fall-back is
// not tried, since the pure-Go reader did recognise the container.
func OpenWithOptions(imagePath string, partIndex int, opts Options) (filesystem.Filesystem, error) {
	_ = partIndex
	fs, err := openContainerAsFilesystemOpts(imagePath, nil, opts)
	if err == nil {
		return fs, nil
	}
	if errors.Is(err, ErrChecksum) {
		return nil, err
	}
	if runtime.GOOS == "darwin" {
		mnt, dev, merr := attachImage(imagePath)
		if merr == nil {
			return &driver{mountpoint: mnt, dev: dev}, nil
		}
	}
	return nil, ErrNoHeader
}

// OpenWithKeys opens an APFS container, trying the supplied keys
// against the FileVault keybag (if encrypted). For unencrypted
// images the keys are ignored. Falls back to hdiutil-mount on
// darwin.
func OpenWithKeys(imagePath string, partIndex int, keys ...string) (filesystem.Filesystem, error) {
	_ = partIndex
	// Try unencrypted real APFS first.
	fs, err := openContainerAsFilesystem(imagePath, nil)
	if err == nil {
		return fs, nil
	}
	if errors.Is(err, ErrChecksum) {
		return nil, err
	}
	// Try FileVault FDE with each supplied passphrase.
	for _, k := range keys {
		if fs, err := openContainerAsFilesystem(imagePath, []byte(k)); err == nil {
			return fs, nil
		}
	}
	// Darwin fallback.
	if runtime.GOOS == "darwin" {
		mnt, dev, merr := attachImage(imagePath)
		if merr == nil {
			return &driver{mountpoint: mnt, dev: dev}, nil
		}
	}
	return nil, ErrNoHeader
}

// openContainerAsFilesystem is the shared opening logic. If
// passphrase is non-nil, the container is treated as FileVault-
// encrypted; otherwise unencrypted APFS is assumed.
func openContainerAsFilesystem(path string, passphrase []byte) (filesystem.Filesystem, error) {
	return openContainerAsFilesystemOpts(path, passphrase, Options{})
}

func openContainerAsFilesystemOpts(path string, passphrase []byte, opts Options) (filesystem.Filesystem, error) {
	if passphrase != nil {
		// FileVault-encrypted path. apfs_fde.go::OpenFDE returns a
		// driver bound to the decrypted container.
		return openEncryptedFilesystem(path, passphrase)
	}
	c, err := OpenContainerRWOptions(path, opts)
	if err != nil {
		// Read-only fallback for non-writable images.
		ro, roerr := OpenContainerOptions(path, opts)
		if roerr != nil {
			return nil, err
		}
		v, verr := ro.OpenVolume(0)
		if verr != nil {
			ro.Close()
			return nil, verr
		}
		return &driver{c: ro, v: v}, nil
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &driver{c: c, v: v}, nil
}

// hdiutilRun runs hdiutil; replaceable by tests.
var hdiutilRun = func(args ...string) ([]byte, error) {
	return exec.Command("hdiutil", args...).CombinedOutput()
}

// hdiutilBackoff is the pause before retry n (1-based); replaceable by tests.
var hdiutilBackoff = func(n int) { time.Sleep(time.Duration(n) * time.Second) }

const (
	hdiutilCreateAttempts = 4
	hdiutilBusy           = "Resource busy"
)

// hdiutilCreate runs `hdiutil create` and retries, a bounded number of times,
// on exactly "Resource busy": hdiutil reports it transiently while the device
// of a just-detached image is still being released (seen once on the macOS CI
// runner, apfs main run 50569436097, while the same tree had passed). The
// partial output file is removed between attempts. Any other error is
// returned at once; after the last attempt the last error is returned.
func hdiutilCreate(path string, args []string) ([]byte, error) {
	var out []byte
	var err error
	for n := 1; n <= hdiutilCreateAttempts; n++ {
		out, err = hdiutilRun(args...)
		if err == nil || !strings.Contains(string(out), hdiutilBusy) {
			return out, err
		}
		if n < hdiutilCreateAttempts {
			_ = os.Remove(path)
			hdiutilBackoff(n)
		}
	}
	return out, err
}

// FormatAppleDmg creates a real Apple DMG formatted as APFS using `hdiutil`.
// This is used by diskimage on macOS to produce images mountable by native tools.
func FormatAppleDmg(path string, sizeBytes int64, cfg FormatConfig) error {
	// hdiutil expects a human size, use megabytes.
	mb := (sizeBytes + (1 << 20) - 1) / (1 << 20)
	sizeArg := fmt.Sprintf("%dm", mb)
	tmpDir, err := os.MkdirTemp("", "hdi-srcfolder-*")
	if err != nil {
		return fmt.Errorf("apfs: tempdir for hdiutil: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	label := cfg.Label
	if label == "" {
		label = "APFS"
	}
	args := []string{"create", "-size", sizeArg, "-fs", "APFS", "-volname", label, "-ov", "-format", "UDRW", "-srcfolder", tmpDir, path}
	out, err := hdiutilCreate(path, args)
	if err != nil {
		return fmt.Errorf("apfs: hdiutil create failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	mp, dev, aerr := attachImage(path)
	if aerr != nil {
		return fmt.Errorf("apfs: attach failed after create: %v: %s", aerr, strings.TrimSpace(string(out)))
	}
	if mp != "" {
		return detachImage(dev, mp)
	}
	if dev == "" {
		return fmt.Errorf("apfs: no device found after attach")
	}
	if out, err = diskutilRun("eraseVolume", "APFS", label, dev); err == nil {
		return detachNamed(dev)
	}
	out, err = diskutilRun("apfs", "createContainer", dev)
	if err != nil {
		return fmt.Errorf("apfs: diskutil format failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	re := regexp.MustCompile(`(/dev/disk[0-9]+s?[0-9]*)`)
	m := re.FindString(string(out))
	container := m
	if container == "" {
		container = dev
	}
	out, err = diskutilRun("apfs", "addVolume", container, "APFS", label)
	if err != nil {
		return fmt.Errorf("apfs: diskutil addVolume failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return detachNamed(container)
}

// diskutilRun runs diskutil; replaceable by tests.
var diskutilRun = func(args ...string) ([]byte, error) {
	return exec.Command("diskutil", args...).CombinedOutput()
}

// attachImage mounts imagePath via hdiutil and returns the mountpoint
// + device node. Used by Open's darwin fallback. A variable so tests can
// force each path of FormatAppleDmg.
var attachImage = attachImageHdiutil

func attachImageHdiutil(imagePath string) (string, string, error) {
	cmd := exec.Command("hdiutil", "attach", "-plist", "-nobrowse", "-noautoopen", "-readwrite", imagePath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("apfs: hdiutil attach failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	pl := exec.Command("plutil", "-convert", "json", "-o", "-", "-")
	pl.Stdin = bytes.NewReader(out)
	jout, jerr := pl.CombinedOutput()
	if jerr == nil {
		var parsed interface{}
		if err := json.Unmarshal(jout, &parsed); err == nil {
			if arr, ok := parsed.([]interface{}); ok {
				for _, item := range arr {
					if dict, ok := item.(map[string]interface{}); ok {
						if ses, ok := dict["system-entities"].([]interface{}); ok {
							for _, se := range ses {
								if ent, ok := se.(map[string]interface{}); ok {
									if mpv, ok := ent["mount-point"]; ok {
										if mp, ok := mpv.(string); ok && mp != "" {
											dev := ""
											if devv, ok := ent["dev-entry"].(string); ok {
												dev = devv
											}
											return mp, dev, nil
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	// XML-plist textual fallback.
	s := string(out)
	if strings.Contains(s, "<plist") {
		for {
			i := strings.Index(s, "<key>mount-point</key>")
			if i == -1 {
				break
			}
			ss := s[i:]
			si := strings.Index(ss, "<string>")
			ei := strings.Index(ss, "</string>")
			if si != -1 && ei != -1 && ei > si {
				mp := ss[si+len("<string>") : ei]
				dictStart := strings.LastIndex(s[:i], "<dict>")
				dictEnd := strings.Index(s[i:], "</dict>")
				dev := ""
				if dictStart != -1 && dictEnd != -1 {
					block := s[dictStart : i+dictEnd]
					di := strings.Index(block, "<key>dev-entry</key>")
					if di != -1 {
						b := block[di:]
						dsi := strings.Index(b, "<string>")
						dei := strings.Index(b, "</string>")
						if dsi != -1 && dei != -1 && dei > dsi {
							dev = b[dsi+len("<string>") : dei]
						}
					}
				}
				return strings.TrimSpace(mp), strings.TrimSpace(dev), nil
			}
			s = s[i+1:]
		}
	}
	// Textual fallback.
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			last := fields[len(fields)-1]
			if strings.HasPrefix(last, "/") {
				dev := fields[0]
				return last, dev, nil
			}
		}
	}
	return "", "", fmt.Errorf("apfs: hdiutil attach output parse failed: %s", strings.TrimSpace(string(out)))
}

const hdiutilDetachAttempts = 4

// devExists reports whether the device node is still there; replaceable by
// tests.
var devExists = func(dev string) bool {
	_, err := os.Stat(dev)
	return err == nil
}

// hdiutilDetach detaches dev. The first attempts are plain `hdiutil detach`,
// which refuses while the volume is in use and so never discards data that is
// not yet flushed; "Resource busy" is retried with a backoff. Only the LAST
// attempt adds -force, because by then the image has had the whole backoff
// (1+2+3 s) to flush and an image that stays attached forever is worse than a
// forced detach of one that is only slow to release. Any other error is
// returned at once. A device node that is gone counts as detached.
func hdiutilDetach(dev string) error {
	var err error
	for n := 1; n <= hdiutilDetachAttempts; n++ {
		args := []string{"detach", dev}
		if n == hdiutilDetachAttempts {
			args = []string{"detach", "-force", dev}
		}
		var out []byte
		out, err = hdiutilRun(args...)
		if err == nil || !devExists(dev) {
			return nil
		}
		err = fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		if !strings.Contains(string(out), hdiutilBusy) {
			return err
		}
		if n < hdiutilDetachAttempts {
			hdiutilBackoff(n)
		}
	}
	return err
}

// detachNamed is hdiutilDetach with the device named in the error.
func detachNamed(dev string) error {
	if err := hdiutilDetach(dev); err != nil {
		return fmt.Errorf("apfs: detach %s: %w", dev, err)
	}
	return nil
}

// isMountpoint is replaceable by tests.
var isMountpoint = pathIsMountpoint

// detachImage detaches dev and removes the mountpoint directory. A success
// from hdiutil is not proof that the volume is unmounted (a vanished device
// node also counts as detached), so the directory is removed only when it is
// verified NOT to be a mountpoint, and with os.Remove, which refuses a
// non-empty directory, never RemoveAll: deleting a still-mounted volume's
// files is the one thing this function must not do. A still-mounted path is
// an error and is kept. A failure names the device or the path.
func detachImage(dev, mountpoint string) error {
	if dev != "" {
		if err := detachNamed(dev); err != nil {
			return err
		}
	}
	if mountpoint != "" {
		if isMountpoint(mountpoint) {
			return fmt.Errorf("apfs: %s is still a mountpoint after detaching %s; left in place", mountpoint, dev)
		}
		os.Remove(mountpoint)
	}
	return nil
}
