package host

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Traffic is what the server's outside interface has received and sent since
// it last started, in bytes.
type Traffic struct{ Received, Sent uint64 }

// ReadTraffic adds up the interfaces that hold a default route. It reads the
// counters of the first process, because the collector itself runs in a
// network namespace with no interfaces. No interface is named.
func ReadTraffic(procRoot string) (Traffic, error) {
	routes, err := bounded.ReadFile(filepath.Join(procRoot, "1", "net", "route"), 1<<20)
	if err != nil {
		return Traffic{}, err
	}
	outside := map[string]bool{}
	for _, line := range strings.Split(string(routes), "\n") {
		f := strings.Fields(line)
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			outside[f[0]] = true
		}
	}
	dev, err := bounded.ReadFile(filepath.Join(procRoot, "1", "net", "dev"), 1<<20)
	if err != nil {
		return Traffic{}, err
	}
	var t Traffic
	found := false
	for _, line := range strings.Split(string(dev), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || len(f) < 9 || !outside[strings.TrimSpace(name)] {
			continue
		}
		in, err1 := strconv.ParseUint(f[0], 10, 64)
		out, err2 := strconv.ParseUint(f[8], 10, 64)
		if err1 != nil || err2 != nil {
			return Traffic{}, errors.New("network counters: malformed")
		}
		t.Received, t.Sent, found = t.Received+in, t.Sent+out, true
	}
	if !found {
		return Traffic{}, errors.New("network counters: no interface with a default route")
	}
	return t, nil
}

// StartedAt is when the kernel started, in Unix seconds, from procRoot/stat.
func StartedAt(procRoot string) (int64, bool) {
	data, err := bounded.ReadFile(filepath.Join(procRoot, "stat"), 1<<20)
	if err != nil {
		return 0, false
	}
	v, ok := statField(data, "btime")
	return int64(v), ok && v > 0
}
