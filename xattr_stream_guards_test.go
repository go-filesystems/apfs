package filesystem_apfs

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errStreamFault = errors.New("injected stream fault")

// nthWriteFault fails the n-th WriteAt after it is installed.
type nthWriteFault struct {
	inner containerWriter
	n     int
	seen  int
	fired bool
}

func (f *nthWriteFault) WriteAt(p []byte, off int64) (int, error) {
	f.seen++
	if f.seen == f.n {
		f.fired = true
		return 0, errStreamFault
	}
	return f.inner.WriteAt(p, off)
}

// offsetWriteFault fails the n-th write that lands exactly at off.
type offsetWriteFault struct {
	inner containerWriter
	off   int64
	n     int
	seen  int
	fired bool
}

func (f *offsetWriteFault) WriteAt(p []byte, off int64) (int, error) {
	if off == f.off {
		if f.seen++; f.seen == f.n {
			f.fired = true
			return 0, errStreamFault
		}
	}
	return f.inner.WriteAt(p, off)
}

// A stored xattr record that SetXAttrStream cannot trust is refused with a
// message naming the problem, before anything is allocated or freed.
func TestSetXAttrStreamRefusesUntrustworthyOldRecords(t *testing.T) {
	const name = "user.s"
	const streamID = 5000
	extKey := encodeFileExtentKey(streamID, 0)
	cases := []struct {
		name    string
		xval    []byte
		extra   func(t *testing.T, v *Volume)
		wantErr string
	}{
		{"value shorter than flags+length", []byte{1, 0}, nil, "existing xattr val too short"},
		{"embedded xattr", []byte{0, 0, 2, 0, 'a', 'b'}, nil, "already exists as an embedded xattr"},
		{"stream flag, no object id", []byte{byte(xattrFlagDataStream), 0, 8, 0, 1, 2, 3, 4}, nil, "stream xattr val too short"},
		{"stored stream id out of range", encodeXattrStreamValue(0xfff0000000000000, 5000, 8192), nil, "does not fit OBJ_ID_MASK"},
		{"old extent record absent", encodeXattrStreamValue(streamID, 5000, 8192), nil, "lookup old extent"},
		{"old extent record undecodable", encodeXattrStreamValue(streamID, 5000, 8192),
			func(t *testing.T, v *Volume) { injectFSRecord(t, v, extKey, []byte{1, 2, 3}) }, "decode old extent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, v := auditFreshVolume(t)
			f, err := v.CreateFile(2, "f", []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			injectFSRecord(t, v, encodeXattrKey(f, name), tc.xval)
			if tc.extra != nil {
				tc.extra(t, v)
			}
			before := readAllocState(t, c, v)
			err = v.SetXAttrStream(f, name, bytes.Repeat([]byte{9}, 5000))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if after := readAllocState(t, c, v); after.fsRecs != before.fsRecs ||
				after.extRef != before.extRef || after.allocCnt != before.allocCnt ||
				!bytes.Equal(after.bitmap, before.bitmap) {
				t.Errorf("a refused call changed the image: %+v -> %+v", before.fsRecs, after.fsRecs)
			}
		})
	}
}

// A failure while the new extent is registered (its extent-ref record, the
// volume's allocation count) must release the extent again: nothing stays
// allocated for a stream the tree never references.
func TestSetXAttrStreamRegistrationFailureReleasesNewExtent(t *testing.T) {
	cases := []struct {
		name string
		off  func(c *Container, v *Volume) int64
		nth  int
	}{
		{"extent-ref record", func(c *Container, v *Volume) int64 {
			return int64(v.apsb.extentRefOID * v.physicalBlockSize())
		}, 1},
		// the first write to the volume superblock is the object-id draw
		{"allocation count", func(c *Container, v *Volume) int64 {
			p, err := c.omapLookup(c.containerOmap, v.apsbOID, ^uint64(0))
			if err != nil {
				t.Fatal(err)
			}
			return int64(p * v.physicalBlockSize())
		}, 2},
	}
	for _, tc := range cases {
		for _, replace := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/replace=%v", tc.name, replace), func(t *testing.T) {
				c, v := auditFreshVolume(t)
				f, err := v.CreateFile(2, "f", []byte("x"))
				if err != nil {
					t.Fatal(err)
				}
				if replace {
					if err := v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{1}, 5000)); err != nil {
						t.Fatal(err)
					}
				}
				before := readAllocState(t, c, v)
				fw := &offsetWriteFault{inner: c.w, off: tc.off(c, v), n: tc.nth}
				c.w = fw
				err = v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{2}, 5000))
				c.w = fw.inner
				if !fw.fired || !errors.Is(err, errStreamFault) {
					t.Fatalf("fired=%v err=%v, want the injected fault", fw.fired, err)
				}
				after := readAllocState(t, c, v)
				if !bytes.Equal(after.bitmap, before.bitmap) {
					t.Error("the new extent is still allocated in the bitmap")
				}
				if after.extRef != before.extRef {
					t.Errorf("extent-ref tree changed:\n%s\n->\n%s", before.extRef, after.extRef)
				}
				if after.allocCnt != before.allocCnt {
					t.Errorf("apfs_fs_alloc_count %d -> %d", before.allocCnt, after.allocCnt)
				}
				if after.fsRecs != before.fsRecs {
					t.Errorf("fs-tree records %d -> %d", before.fsRecs, after.fsRecs)
				}
			})
		}
	}
}

// onWriteHook runs hook just before the first write that lands at off.
type onWriteHook struct {
	inner containerWriter
	off   int64
	hook  func()
	done  bool
}

func (f *onWriteHook) WriteAt(p []byte, off int64) (int, error) {
	if off == f.off && !f.done {
		f.done = true
		f.hook()
	}
	return f.inner.WriteAt(p, off)
}

// A root leaf that cannot be read back when the tree is rewritten is
// reported. The node is damaged after the extent was registered, which is
// the last point before the tree rewrite.
func TestSetXAttrStreamReportsUnreadableRootLeaf(t *testing.T) {
	c, v := auditFreshVolume(t)
	f, err := v.CreateFile(2, "f", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if !v.rootNode.IsLeaf() {
		t.Fatal("fixture root is not a leaf")
	}
	hook := &onWriteHook{inner: c.w, off: int64(v.apsb.extentRefOID * v.physicalBlockSize()),
		hook: func() { v.rootNode.nKeys = 5000 }}
	c.w = hook
	err = v.SetXAttrStream(f, "user.s", bytes.Repeat([]byte{3}, 5000))
	c.w = hook.inner
	if !hook.done {
		t.Fatal("the extent-ref write never happened")
	}
	if err == nil {
		t.Fatal("SetXAttrStream succeeded on an unreadable root leaf")
	}
}

// streamFaultImage builds an image holding a file and one stream xattr
// "user.s" and returns its bytes and the file's id. With filler > 0 the FS
// tree has index nodes, which selects the multi-level write path.
func streamFaultImage(t *testing.T, filler int) ([]byte, uint64) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "base.apfs")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FormatContainer(path, 1<<23, "SF"); err != nil {
		t.Fatal(err)
	}
	c, err := OpenContainerRW(path)
	if err != nil {
		t.Fatal(err)
	}
	v, err := c.OpenVolume(0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < filler; i++ {
		if _, err := v.CreateFile(2, fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 40)), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if (filler > 0) == v.rootNode.IsLeaf() {
		t.Fatalf("filler=%d: FS-tree root leaf=%v", filler, v.rootNode.IsLeaf())
	}
	target, err := v.CreateFile(2, "t.txt", []byte("t"))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetXAttrStream(target, "user.s", bytes.Repeat([]byte{1}, 5000)); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw, target
}

// Every write and every read SetXAttrStream makes, in the single-leaf and the
// multi-level FS-tree paths, for a new and for a replaced xattr, reports its
// failure.
func TestSetXAttrStreamReportsEveryFault(t *testing.T) {
	for _, filler := range []int{0, 150} {
		raw, target := streamFaultImage(t, filler)
		for _, xname := range []string{"user.new", "user.s"} {
			for _, kind := range []string{"write", "read"} {
				t.Run(fmt.Sprintf("filler=%d/%s/%s", filler, xname, kind), func(t *testing.T) {
					p := filepath.Join(t.TempDir(), "run.apfs") // one file, rewritten per run
					faulted := 0
					for k := 1; k < 500; k++ {
						if err := os.WriteFile(p, raw, 0o600); err != nil {
							t.Fatal(err)
						}
						c, err := OpenContainerRW(p)
						if err != nil {
							t.Fatal(err)
						}
						v, err := c.OpenVolume(0)
						if err != nil {
							t.Fatal(err)
						}
						var fired bool
						var serr error
						payload := bytes.Repeat([]byte{2}, 6000)
						if kind == "write" {
							fw := &nthWriteFault{inner: c.w, n: k}
							c.w = fw
							serr = v.SetXAttrStream(target, xname, payload)
							c.w, fired = fw.inner, fw.fired
						} else {
							fr := &nthReadFault{r: c.r, n: k, err: errStreamFault}
							c.r = fr
							serr = v.SetXAttrStream(target, xname, payload)
							c.r, fired = fr.r, fr.fired
						}
						c.Close()
						if !fired {
							if serr != nil {
								t.Fatalf("clean call failed: %v", serr)
							}
							break
						}
						faulted++
						if !errors.Is(serr, errStreamFault) {
							t.Errorf("%s #%d: err = %v, want the injected fault", kind, k, serr)
						}
					}
					if faulted < 3 {
						t.Fatalf("only %d faults were exercised", faulted)
					}
				})
			}
		}
	}
}
