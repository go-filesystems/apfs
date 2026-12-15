package filesystem_apfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// maskingDriver formats an image holding /src.txt and returns a read-write
// driver over it, plus the image path and src.txt's inode id.
func maskingDriver(t *testing.T) (*driver, string, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mask.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<22, "Mask"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	oid, err := v.CreateFile(2, "src.txt", []byte("src"))
	if err != nil {
		t.Fatal(err)
	}
	return &driver{c: c, v: v}, path, oid
}

// faultOn makes the FS-tree lookup of key fail with err; all others pass.
func faultOn(v *Volume, key []byte, err error) {
	v.renameLookupHook = func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
		if bytes.Equal(k, key) {
			return nil, nil, err
		}
		return next(k)
	}
}

// A lookup that fails for any reason other than absence must be refused by
// every create-if-absent path, and the image must stay byte-identical
// (https://pkg.go.dev/io/fs#ErrNotExist: only ErrNotExist means "absent").
func TestCreatePathsRefuseUnreadableLookup(t *testing.T) {
	ioErr := errors.New("injected read fault")
	cases := []struct {
		name string
		key  func(oid uint64) []byte
		op   func(d *driver, oid uint64) error
	}{
		{"Symlink", func(uint64) []byte { return encodeDrecKey(2, "lnk") },
			func(d *driver, _ uint64) error { return d.Symlink("/src.txt", "/lnk") }},
		{"Link", func(uint64) []byte { return encodeDrecKey(2, "hl") },
			func(d *driver, _ uint64) error { return d.Link("/src.txt", "/hl") }},
		{"WriteFile", func(uint64) []byte { return encodeDrecKey(2, "w.txt") },
			func(d *driver, _ uint64) error { return d.WriteFile("/w.txt", []byte("x"), 0o644) }},
		{"WriteFile parent", func(uint64) []byte { return encodeDrecKey(2, "dir") },
			func(d *driver, _ uint64) error { return d.WriteFile("/dir/w.txt", []byte("x"), 0o644) }},
		{"MkDir", func(uint64) []byte { return encodeDrecKey(2, "sub") },
			func(d *driver, _ uint64) error { return d.MkDir("/sub", 0o755) }},
		{"SetXAttrStream", func(oid uint64) []byte { return encodeXattrKey(oid, "user.s") },
			func(d *driver, oid uint64) error { return d.v.SetXAttrStream(oid, "user.s", []byte("payload")) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, path, oid := maskingDriver(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			faultOn(d.v, tc.key(oid), ioErr)
			err = tc.op(d, oid)
			d.v.renameLookupHook = nil
			if !errors.Is(err, ioErr) {
				t.Fatalf("err = %v, want it to wrap the injected fault", err)
			}
			after, rerr := os.ReadFile(path)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("image changed although the create was refused")
			}
		})
	}
}

// WriteFile must not auto-create a parent when resolving it failed for a
// reason other than absence: here only the FIRST lookup of the parent faults
// (the one resolvePath makes), so a mkdir that went ahead would succeed.
func TestWriteFileParentFaultDoesNotMkdir(t *testing.T) {
	ioErr := errors.New("injected read fault")
	d, path, _ := maskingDriver(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key := encodeDrecKey(2, "dir")
	n := 0
	d.v.renameLookupHook = func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
		if bytes.Equal(k, key) {
			if n++; n == 1 {
				return nil, nil, ioErr
			}
		}
		return next(k)
	}
	err = d.WriteFile("/dir/w.txt", []byte("x"), 0o644)
	d.v.renameLookupHook = nil
	if !errors.Is(err, ioErr) {
		t.Fatalf("err = %v, want the injected fault", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("image changed although the parent was unreadable")
	}
}

// A name found with a corrupt (short) drec value is not a free name: WriteFile
// and MkDir refuse and write nothing.
func TestWriteFileMkDirRefuseShortDrecValue(t *testing.T) {
	cases := []struct {
		name string
		op   func(d *driver) error
	}{
		{"WriteFile", func(d *driver) error { return d.WriteFile("/short.txt", []byte("x"), 0o644) }},
		{"MkDir", func(d *driver) error { return d.MkDir("/short.txt", 0o755) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, path, _ := maskingDriver(t)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			key := encodeDrecKey(2, "short.txt")
			d.v.renameLookupHook = func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
				if bytes.Equal(k, key) {
					return k, []byte{1, 2, 3}, nil
				}
				return next(k)
			}
			noPanic(t, tc.name, func() { err = tc.op(d) })
			d.v.renameLookupHook = nil
			if err == nil || !strings.Contains(err.Error(), "too short") {
				t.Fatalf("err = %v, want a \"drec val too short\" refusal", err)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("image changed although the create was refused")
			}
		})
	}
}

// A drec pointing at an inode that cannot be read is refused by WriteFile, and
// nothing is written.
func TestWriteFileRefusesUnreadableInode(t *testing.T) {
	d, path, _ := maskingDriver(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key := encodeDrecKey(2, "dangling.txt")
	d.v.renameLookupHook = func(k []byte, next func([]byte) ([]byte, []byte, error)) ([]byte, []byte, error) {
		if bytes.Equal(k, key) {
			return k, []byte{0xFF, 0xFF, 0xFF, 0x0F, 0, 0, 0, 0}, nil // inode 0x0FFFFFFF: absent
		}
		return next(k)
	}
	err = d.WriteFile("/dangling.txt", []byte("x"), 0o644)
	d.v.renameLookupHook = nil
	if err == nil || !strings.Contains(err.Error(), "inode") {
		t.Fatalf("err = %v, want an inode refusal", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("image changed although the write was refused")
	}
}

// An existing name is still refused, and nothing is written.
func TestLinkSymlinkRefuseExistingName(t *testing.T) {
	d, path, _ := maskingDriver(t)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Link("/src.txt", "/src.txt"); err == nil {
		t.Fatal("Link over an existing name succeeded")
	}
	if err := d.Symlink("/x", "/src.txt"); err == nil {
		t.Fatal("Symlink over an existing name succeeded")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("image changed although the create was refused")
	}
}

// resolvePath returns ErrNotExist only for a genuine absence.
func TestResolvePathDistinguishesAbsenceFromFault(t *testing.T) {
	ioErr := errors.New("injected read fault")
	d, _, _ := maskingDriver(t)
	if _, _, err := d.resolvePath("/nope"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent name: err = %v, want ErrNotExist", err)
	}
	faultOn(d.v, encodeDrecKey(2, "src.txt"), ioErr)
	_, _, err := d.resolvePath("/src.txt")
	d.v.renameLookupHook = nil
	if !errors.Is(err, ioErr) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("faulted name: err = %v, want the fault and not ErrNotExist", err)
	}
}
