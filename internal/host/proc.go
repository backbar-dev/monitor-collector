// Package host reads the host's own measurements: memory, CPU and load from
// /proc, filesystems through statfs, and containers through the cgroup tree
// and Docker's metadata files. It never talks to the Docker socket.
package host

import (
	"bufio"
	"bytes"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Memory is /proc/meminfo, in KiB.
type Memory struct {
	TotalKiB, AvailableKiB, SwapTotalKiB, SwapFreeKiB uint64
}

// ReadMemory parses procRoot/meminfo.
func ReadMemory(procRoot string) (Memory, error) {
	data, err := bounded.ReadFile(filepath.Join(procRoot, "meminfo"), 64<<10)
	if err != nil {
		return Memory{}, err
	}
	var m Memory
	found := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			m.TotalKiB = v
			found++
		case "MemAvailable:":
			m.AvailableKiB = v
			found++
		case "SwapTotal:":
			m.SwapTotalKiB = v
			found++
		case "SwapFree:":
			m.SwapFreeKiB = v
			found++
		}
	}
	if found != 4 || m.TotalKiB == 0 || m.AvailableKiB > m.TotalKiB || m.SwapFreeKiB > m.SwapTotalKiB {
		return Memory{}, fmt.Errorf("meminfo: malformed")
	}
	return m, nil
}

// CPUTimes is the aggregate "cpu" line of /proc/stat, in clock ticks.
type CPUTimes struct {
	Busy, Total uint64
}

// ReadCPU parses the aggregate line of procRoot/stat and counts the cores.
func ReadCPU(procRoot string) (CPUTimes, int, error) {
	data, err := bounded.ReadFile(filepath.Join(procRoot, "stat"), 1<<20)
	if err != nil {
		return CPUTimes{}, 0, err
	}
	var t CPUTimes
	cores := 0
	seen := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		switch {
		case f[0] == "cpu":
			if len(f) < 5 {
				return CPUTimes{}, 0, fmt.Errorf("stat: malformed cpu line")
			}
			var vals []uint64
			for _, s := range f[1:] {
				v, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					return CPUTimes{}, 0, fmt.Errorf("stat: malformed cpu line")
				}
				vals = append(vals, v)
			}
			// user nice system idle iowait irq softirq steal [guest guest_nice]
			// guest time is already counted in user and nice.
			n := len(vals)
			if n > 8 {
				n = 8
			}
			var total uint64
			for _, v := range vals[:n] {
				total += v
			}
			idle := vals[3]
			if len(vals) > 4 {
				idle += vals[4]
			}
			t = CPUTimes{Busy: total - idle, Total: total}
			seen = true
		case strings.HasPrefix(f[0], "cpu"):
			if _, err := strconv.Atoi(f[0][3:]); err == nil {
				cores++
			}
		}
	}
	if !seen || cores == 0 || t.Total == 0 {
		return CPUTimes{}, 0, fmt.Errorf("stat: malformed")
	}
	return t, cores, nil
}

// BusyShare is the share of all cores that was busy between a and b.
func BusyShare(a, b CPUTimes) (float64, bool) {
	if b.Total <= a.Total || b.Busy < a.Busy {
		return 0, false
	}
	s := float64(b.Busy-a.Busy) / float64(b.Total-a.Total)
	if s < 0 || s > 1 {
		return 0, false
	}
	return s, true
}

// Load is /proc/loadavg.
type Load struct{ One, Five, Fifteen float64 }

// ReadLoad parses procRoot/loadavg.
func ReadLoad(procRoot string) (Load, error) {
	data, err := bounded.ReadFile(filepath.Join(procRoot, "loadavg"), 4<<10)
	if err != nil {
		return Load{}, err
	}
	f := strings.Fields(string(data))
	if len(f) < 3 {
		return Load{}, fmt.Errorf("loadavg: malformed")
	}
	var v [3]float64
	for i := range v {
		x, err := strconv.ParseFloat(f[i], 64)
		if err != nil || x < 0 || x > 1e6 {
			return Load{}, fmt.Errorf("loadavg: malformed")
		}
		v[i] = x
	}
	return Load{v[0], v[1], v[2]}, nil
}
