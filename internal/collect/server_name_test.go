package collect

import (
	"slices"
	"testing"
)

func TestServerNames(t *testing.T) {
	for h, want := range map[string][]string{
		"clinic-7":             {"clinic-7"},
		"backbar-run":          {"backbar-run"},
		"clinic-7.example.org": {"clinic-7.example.org", "clinic-7"},
		// Words that the published texts have on every server.
		"server":             nil,
		"Monitor":            nil,
		"cis-scan":           nil,
		"backup-verify":      nil,
		"server.example.org": {"server.example.org"},
		// Not a whole part of a job's name.
		"cis-sca": {"cis-sca"},
	} {
		if got := serverNames(h); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", h, got, want)
		}
	}
}
