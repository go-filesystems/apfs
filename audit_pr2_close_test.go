package filesystem_apfs

import (
	"encoding/binary"
	"errors"
	"testing"
)

// memBackend is a tiny in-memory containerReader+containerWriter that counts
// writes and can be told to fail.
type memBackend struct {
	data     []byte
	writes   int
	failRead bool
	failWrit bool
}

func (m *memBackend) ReadAt(p []byte, off int64) (int, error) {
	if m.failRead {
		return 0, errors.New("read boom")
	}
	copy(p, m.data[off:])
	return len(p), nil
}

func (m *memBackend) WriteAt(p []byte, off int64) (int, error) {
	if m.failWrit {
		return 0, errors.New("write boom")
	}
	m.writes++
	copy(m.data[off:], p)
	return len(p), nil
}

// newPersistFixture builds a container of 4 blocks of 4096 bytes: block 0 and
// the descriptor copy (block 2) carry nx_next_oid = onDisk, sealed.
func newPersistFixture(onDisk, cursor uint64) (*Container, *memBackend) {
	m := &memBackend{data: make([]byte, 4*4096)}
	for _, bn := range []int{0, 2} {
		b := m.data[bn*4096 : (bn+1)*4096]
		binary.LittleEndian.PutUint64(b[88:96], onDisk)
		sealBlock(b)
	}
	c := &Container{r: m, w: m}
	c.sb = &nxSuperblockNative{}
	c.sb.blockSize = 4096
	c.sb.xpDescBase = 1
	c.sb.xpDescIndex = 0
	c.sb.xpDescLen = 2
	c.allocOIDCursor = cursor
	return c, m
}

func nextOIDAt(m *memBackend, bn int) uint64 {
	return binary.LittleEndian.Uint64(m.data[bn*4096+88 : bn*4096+96])
}

func TestPersistNextOID(t *testing.T) {
	t.Run("advances both copies and reseals", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		for _, bn := range []int{0, 2} {
			if got := nextOIDAt(m, bn); got != 50 {
				t.Errorf("block %d nx_next_oid=%d want 50", bn, got)
			}
			if err := verifyObjectBlock(uint64(bn), m.data[bn*4096:(bn+1)*4096]); err != nil {
				t.Errorf("block %d not resealed: %v", bn, err)
			}
		}
		if m.writes != 2 {
			t.Errorf("writes=%d want 2", m.writes)
		}
	})
	t.Run("skips a block already at or past the cursor", func(t *testing.T) {
		c, m := newPersistFixture(60, 50)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if m.writes != 0 || nextOIDAt(m, 0) != 60 {
			t.Errorf("writes=%d next=%d, want untouched", m.writes, nextOIDAt(m, 0))
		}
	})
	t.Run("no-op when cursor never moved", func(t *testing.T) {
		c, m := newPersistFixture(10, 0)
		if err := c.Close(); err != nil || m.writes != 0 {
			t.Errorf("err=%v writes=%d", err, m.writes)
		}
	})
	t.Run("no-op with zero block size", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		c.sb.blockSize = 0
		if err := c.Close(); err != nil || m.writes != 0 {
			t.Errorf("err=%v writes=%d", err, m.writes)
		}
	})
	t.Run("read error is reported", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		m.failRead = true
		if err := c.Close(); err == nil {
			t.Error("want error")
		}
	})
	t.Run("write error is reported", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		m.failWrit = true
		if err := c.Close(); err == nil {
			t.Error("want error")
		}
	})
	t.Run("closer error is returned and the closer still runs", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		boom := errors.New("closer boom")
		ran := false
		c.closer = func() error { ran = true; return boom }
		if err := c.Close(); !errors.Is(err, boom) {
			t.Errorf("err=%v want closer error", err)
		}
		if !ran || nextOIDAt(m, 0) != 50 {
			t.Errorf("ran=%v next=%d", ran, nextOIDAt(m, 0))
		}
	})
	t.Run("closer error wins over persist error", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		m.failWrit = true
		boom := errors.New("closer boom")
		c.closer = func() error { return boom }
		if err := c.Close(); !errors.Is(err, boom) {
			t.Errorf("err=%v want closer error", err)
		}
	})
	t.Run("clean closer returns persist error", func(t *testing.T) {
		c, m := newPersistFixture(10, 50)
		m.failWrit = true
		c.closer = func() error { return nil }
		if err := c.Close(); err == nil {
			t.Error("want persist error")
		}
	})
}
