package filesystem_apfs

// driver_readonly_guard_test.go — pins the driver's OWN read-only guard
// (`d.c.w == nil` under opMu) of each of the ten mutators. The volume and
// container layers refuse a read-only write with the same ErrReadOnly
// sentinel, so an error check alone cannot tell the two apart. Each case
// therefore carries three witnesses that only the driver guard produces:
//
//  1. the error is the bare ErrReadOnly (== , not wrapped), although the
//     arguments are chosen so that WITHOUT the guard the call fails earlier
//     with a different error (empty name, missing path, negative size) or
//     wraps the sentinel;
//  2. the path cache primed before the call is still populated afterwards: the
//     guard returns before the mutator's invalidatePathCache, which every
//     mutator reaches without the guard (this is the witness for GrowTo and
//     Resize, whose container layer returns the very same bare sentinel);
//  3. opMu is not left held (a deferred Unlock is not skipped).

import "testing"

func TestDriverReadOnlyGuardIsTheDriversOwn(t *testing.T) {
	cases := []struct {
		name string
		call func(d *driver) error
	}{
		{"WriteFile", func(d *driver) error { return d.WriteFile("/", []byte("x"), 0o644) }},
		{"Symlink", func(d *driver) error { return d.Symlink("/seed.txt", "/") }},
		{"Link", func(d *driver) error { return d.Link("/missing", "/alias") }},
		{"Truncate", func(d *driver) error { return d.Truncate("/seed.txt", -1) }},
		{"GrowTo", func(d *driver) error { return d.GrowTo(1 << 24) }},
		{"Resize", func(d *driver) error { return d.Resize(1 << 24) }},
		{"MkDir", func(d *driver) error { return d.MkDir("/", 0o755) }},
		{"DeleteFile", func(d *driver) error { return d.DeleteFile("/") }},
		{"DeleteDir", func(d *driver) error { return d.DeleteDir("/missing") }},
		{"Rename", func(d *driver) error { return d.Rename("", "") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newRODriver(t)
			if _, _, err := d.resolvePath("/seed.txt"); err != nil {
				t.Fatalf("prime path cache: %v", err)
			}
			if _, ok := d.pathCacheLookup("/seed.txt"); !ok {
				t.Fatal("path cache not primed")
			}
			if err := tc.call(d); err != ErrReadOnly {
				t.Errorf("%s on a read-only driver: got %v, want the bare ErrReadOnly of the driver guard", tc.name, err)
			}
			if _, ok := d.pathCacheLookup("/seed.txt"); !ok {
				t.Errorf("%s: the path cache was invalidated, so the call went past the driver guard", tc.name)
			}
			if !d.opMu.TryLock() {
				t.Fatalf("%s: opMu is still held after the refusal", tc.name)
			}
			d.opMu.Unlock()
		})
	}
}
