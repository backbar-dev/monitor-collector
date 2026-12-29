package host

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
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

// Addresses are the server's own addresses, except loopback and link-local
// ones. They are the first process's, for the reason ReadTraffic gives.
func Addresses(procRoot string) []string {
	var out []string
	add := func(a netip.Addr) {
		if a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !slices.Contains(out, a.String()) {
			out = append(out, a.String())
		}
	}
	// An address of the server itself is a line "|-- 192.0.2.1", then
	// "/32 host LOCAL".
	if data, err := bounded.ReadFile(filepath.Join(procRoot, "1", "net", "fib_trie"), 4<<20); err == nil {
		var last netip.Addr
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if a, ok := strings.CutPrefix(line, "|-- "); ok {
				last, _ = netip.ParseAddr(a)
			} else if line == "/32 host LOCAL" {
				add(last)
			}
		}
	}
	if data, err := bounded.ReadFile(filepath.Join(procRoot, "1", "net", "if_inet6"), 1<<20); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if f := strings.Fields(line); len(f) > 0 {
				if b, err := hex.DecodeString(f[0]); err == nil {
					a, _ := netip.AddrFromSlice(b)
					add(a)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
