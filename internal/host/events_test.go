package host

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMemoryEventCoverage(t *testing.T) {
	for _, tc := range []struct {
		body  string
		count uint64
		ok    bool
	}{
		{"", 0, false}, {"oom 1\n", 0, false}, {"oom_kill invalid\n", 0, false}, {"oom_kill 0\n", 0, true}, {"oom_kill 3\n", 3, true},
	} {
		dir := t.TempDir()
		if tc.body != "" {
			if err := os.WriteFile(filepath.Join(dir, "memory.events"), []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if got, ok := oomKills(dir); got != tc.count || ok != tc.ok {
			t.Errorf("input %q got %d,%v", tc.body, got, ok)
		}
	}
}
