//go:build linux || darwin

package host

import (
	"runtime"
	"syscall"
)

// SelfCost is this process's CPU time in milliseconds and its peak resident
// memory in MiB, from getrusage.
func SelfCost() (cpuMs, maxRSSMiB float64, err error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, 0, err
	}
	cpu := float64(ru.Utime.Sec+ru.Stime.Sec)*1000 + float64(ru.Utime.Usec+ru.Stime.Usec)/1000
	rss := float64(ru.Maxrss) / 1024 // KiB on Linux
	if runtime.GOOS == "darwin" {
		rss = float64(ru.Maxrss) / (1 << 20) // bytes on macOS
	}
	return cpu, rss, nil
}
