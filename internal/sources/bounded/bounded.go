// Package bounded reads files with a size limit, refusing anything larger
// rather than reading part of it.
package bounded

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// ErrTooLarge is returned for a file over its limit.
var ErrTooLarge = errors.New("input over its size limit")

// ReadFile reads path whole, refusing a file larger than limit bytes, a
// directory or anything that is not a regular file.
func ReadFile(path string, limit int64) ([]byte, error) {
	return readFile(path, limit, 0)
}

// ReadFileNoFollow is ReadFile for a file in a folder someone else writes,
// such as the records folders: a link at the last component is refused,
// never followed.
func ReadFileNoFollow(path string, limit int64) ([]byte, error) {
	return readFile(path, limit, syscall.O_NOFOLLOW)
}

func readFile(path string, limit int64, flags int) ([]byte, error) {
	f, err := open(path, limit, flags)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	return data, nil
}

// Open opens a regular file no larger than limit.
func Open(path string, limit int64) (*os.File, error) {
	return open(path, limit, 0)
}

func open(path string, limit int64, flags int) (*os.File, error) {
	f, st, err := openRegular(path, flags)
	if err != nil {
		return nil, err
	}
	if st.Size() > limit {
		f.Close()
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	return f, nil
}

// OpenLogNoFollow returns the opened log and its metadata for rotation
// checks. Logs can grow beyond a single read, so the caller bounds the read.
func OpenLogNoFollow(path string) (*os.File, os.FileInfo, error) {
	if st, err := os.Lstat(path); err != nil {
		return nil, nil, err
	} else if !st.Mode().IsRegular() {
		return nil, nil, errors.New("not a regular file")
	}
	return openRegular(path, syscall.O_NOFOLLOW)
}

func openRegular(path string, flags int) (*os.File, os.FileInfo, error) {
	// No waiting on a named pipe swapped in after the caller looked at the
	// entry: the regular-file check below refuses what is opened. Configured
	// paths may be links (/etc/machine-id is on some systems); files in a
	// folder someone else writes are opened with O_NOFOLLOW as well.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|flags, 0)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	return f, st, nil
}

// Reader wraps r so that reading past limit fails rather than truncating.
func Reader(r io.Reader, limit int64) io.Reader { return &capped{r: r, left: limit} }

type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, ErrTooLarge
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
