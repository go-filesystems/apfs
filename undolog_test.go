package filesystem_apfs

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

type memIO struct {
	buf      []byte
	readErr  error
	writeErr error
	writes   int
}

func (m *memIO) ReadAt(p []byte, off int64) (int, error) {
	if m.readErr != nil {
		return 0, m.readErr
	}
	if off >= int64(len(m.buf)) {
		return 0, io.EOF
	}
	n := copy(p, m.buf[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memIO) WriteAt(p []byte, off int64) (int, error) {
	m.writes++
	if m.writeErr != nil {
		return 0, m.writeErr
	}
	if need := int(off) + len(p); need > len(m.buf) {
		m.buf = append(m.buf, make([]byte, need-len(m.buf))...)
	}
	copy(m.buf[off:], p)
	return len(p), nil
}

func TestUndoWriterRollsBackNewestFirst(t *testing.T) {
	m := &memIO{buf: []byte("abcdefgh")}
	u := &undoWriter{r: m, w: m}
	if _, err := u.WriteAt([]byte("XXXX"), 2); err != nil {
		t.Fatal(err)
	}
	if _, err := u.WriteAt([]byte("YY"), 3); err != nil { // overlaps the first
		t.Fatal(err)
	}
	// A range that runs past the end: only the part that existed is restored.
	if _, err := u.WriteAt([]byte("ZZZZ"), 6); err != nil {
		t.Fatal(err)
	}
	if err := u.rollback(); err != nil {
		t.Fatal(err)
	}
	if got := string(m.buf[:8]); got != "abcdefgh" {
		t.Fatalf("after rollback image = %q, want abcdefgh", got)
	}
	if len(u.log) != 0 {
		t.Fatal("journal not cleared")
	}
}

// A range that lay wholly past the end has no pre-image: rollback must not
// issue a write for it.
func TestUndoWriterSkipsRangesWithoutPreImage(t *testing.T) {
	m := &memIO{buf: []byte("abcd")}
	u := &undoWriter{r: m, w: m}
	if _, err := u.WriteAt([]byte("ZZ"), 100); err != nil {
		t.Fatal(err)
	}
	before := m.writes
	if err := u.rollback(); err != nil {
		t.Fatal(err)
	}
	if m.writes != before {
		t.Fatalf("rollback wrote %d times for a range with no pre-image", m.writes-before)
	}
}

func TestUndoWriterPreImageFaultWritesNothing(t *testing.T) {
	ioErr := errors.New("read fault")
	m := &memIO{buf: []byte("abcd"), readErr: ioErr}
	u := &undoWriter{r: m, w: m}
	if _, err := u.WriteAt([]byte("XX"), 0); !errors.Is(err, ioErr) {
		t.Fatalf("err = %v, want the read fault", err)
	}
	if m.writes != 0 || !bytes.Equal(m.buf, []byte("abcd")) {
		t.Fatalf("a write happened despite the pre-image fault (writes=%d buf=%q)", m.writes, m.buf)
	}
}

func TestUndoWriterReportsRollbackFailure(t *testing.T) {
	werr := errors.New("write fault")
	m := &memIO{buf: []byte("abcd")}
	u := &undoWriter{r: m, w: m}
	if _, err := u.WriteAt([]byte("XX"), 0); err != nil {
		t.Fatal(err)
	}
	m.writeErr = werr
	if err := u.rollback(); !errors.Is(err, werr) {
		t.Fatalf("rollback err = %v, want the write fault", err)
	}
}
