package host

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, s string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMalformedProcRefused(t *testing.T) {
	d := t.TempDir()
	for _, s := range []string{"", "MemTotal: 10 kB\n", "MemTotal: 10 kB\nMemAvailable: 20 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n"} {
		write(t, d, "meminfo", s)
		if _, err := ReadMemory(d); err == nil {
			t.Errorf("meminfo %q accepted", s)
		}
	}
	for _, s := range []string{"", "cpu 1 2\n", "cpu a b c d e\ncpu0 1 1 1 1\n", "cpu 1 1 1 1 1\n"} {
		write(t, d, "stat", s)
		if _, _, err := ReadCPU(d); err == nil {
			t.Errorf("stat %q accepted", s)
		}
	}
	for _, s := range []string{"", "x y z", "-1 0 0"} {
		write(t, d, "loadavg", s)
		if _, err := ReadLoad(d); err == nil {
			t.Errorf("loadavg %q accepted", s)
		}
	}
	// An oversized file is refused, not read in part.
	big := make([]byte, 70<<10)
	write(t, d, "meminfo", string(big))
	if _, err := ReadMemory(d); err == nil {
		t.Error("an oversized meminfo was accepted")
	}
}

func TestBusyShare(t *testing.T) {
	if s, ok := BusyShare(CPUTimes{10, 100}, CPUTimes{35, 200}); !ok || s != 0.25 {
		t.Errorf("share %v %v", s, ok)
	}
	if _, ok := BusyShare(CPUTimes{10, 100}, CPUTimes{10, 100}); ok {
		t.Error("no elapsed time gave a share")
	}
	if _, ok := BusyShare(CPUTimes{50, 100}, CPUTimes{10, 200}); ok {
		t.Error("counters that went backwards gave a share")
	}
}

func TestCgroupfsLayout(t *testing.T) {
	root := t.TempDir()
	id := "f" + string(make([]byte, 0)) + "000000000000000000000000000000000000000000000000000000000000000"
	cg := filepath.Join(root, "cgroup", "docker", id)
	os.MkdirAll(cg, 0o755)
	write(t, cg, "memory.current", "1048576\n")
	meta := filepath.Join(root, "docker", "containers", id)
	os.MkdirAll(meta, 0o755)
	write(t, meta, "config.v2.json", `{"State":{"Running":true},"Config":{"Labels":{"com.docker.compose.service":"x"}}}`)
	cs, err := ReadContainers(filepath.Join(root, "docker"), filepath.Join(root, "cgroup"))
	if err != nil || len(cs) != 1 || !cs[0].HasMemory || cs[0].MemoryBytes != 1<<20 || cs[0].Service != "x" {
		t.Fatalf("%+v %v", cs, err)
	}
}
