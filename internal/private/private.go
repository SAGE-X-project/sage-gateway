// Package private opens files with secrets.
package private

import (
	"errors"
	"os"
	"runtime"
)

// ErrMode is returned for a file that other users can read.
var ErrMode = errors.New("other users can read the file; use chmod 600")

// Open opens the file path and refuses one that other users can read.
func Open(path string) (*os.File, error) {
	f, err := os.Open(path) // #nosec G304 -- path supplied by the operator
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	// The mode says nothing about access to a pipe, nor on Windows.
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 && runtime.GOOS != "windows" {
		err = ErrMode
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
