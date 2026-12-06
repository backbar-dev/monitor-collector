//go:build linux || darwin

package host

import "syscall"

// DiskUsage is one filesystem's use.
type DiskUsage struct {
	TotalBytes, UsedBytes, AvailBytes uint64
	Inodes, InodesFree                uint64
}

// ReadDisk measures the filesystem holding path. Used space counts the
// blocks reserved for root as used, as df does.
func ReadDisk(path string) (DiskUsage, error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return DiskUsage{}, err
	}
	bs := uint64(s.Bsize)
	total := uint64(s.Blocks) * bs
	free := uint64(s.Bfree) * bs
	return DiskUsage{
		TotalBytes: total,
		UsedBytes:  total - free,
		AvailBytes: uint64(s.Bavail) * bs,
		Inodes:     uint64(s.Files),
		InodesFree: uint64(s.Ffree),
	}, nil
}
