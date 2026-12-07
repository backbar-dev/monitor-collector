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
	f, err := Open(path, limit)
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
	// No following a link, and no waiting on a named pipe swapped in after
	// the caller looked at the entry: the regular-file check below refuses
	// what is opened.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("not a regular file")
	}
	if st.Size() > limit {
		f.Close()
		return nil, fmt.Errorf("%w (%d bytes)", ErrTooLarge, limit)
	}
	return f, nil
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
