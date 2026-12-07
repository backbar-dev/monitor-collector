//go:build unix

package sources

import (
	"os"
	"syscall"
)

// linkCount is the number of hard links to a file, or 0 when unknown.
func linkCount(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 0
}
