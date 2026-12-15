package filesystem_apfs

import (
	"errors"
	"os"
)

// lookupExisting reports whether the FS-tree holds an entry for key. Only a
// genuine absence (os.ErrNotExist, https://pkg.go.dev/io/fs#ErrNotExist) means
// "not there": found is false and err is nil. Any other error (I/O fault,
// corrupt key, checksum failure) is returned, so a create-if-absent caller
// refuses instead of inserting a second record under a name it could not read.
// The lookup goes through renameLookup so a test can inject a fault.
func (v *Volume) lookupExisting(key []byte) (val []byte, found bool, err error) {
	_, val, err = v.renameLookup(key)
	if err == nil {
		return val, true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, err
}
