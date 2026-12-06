package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Retention of assurance runs: a year, and no more than this many per suite.
const (
	RunRetention = 365 * 24 * time.Hour
	MaxRunsKept  = 26
)

var runIDRe = regexp.MustCompile(`^[a-z0-9-]+-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z-[0-9a-f]{6}$`)

// Archive keeps each suite's published runs, by their immutable IDs, and the
// last attempt to read each suite, in the private state folder.
type Archive struct {
	dir string
}

// Attempts is the last attempt per suite.
type Attempts map[string]snapshot.Attempt

// OpenArchive opens (and creates) the archive under stateDir.
func OpenArchive(stateDir string) (*Archive, error) {
	dir := filepath.Join(stateDir, "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Archive{dir: dir}, nil
}

// Put stores a run unless a run with its ID is already stored; a run's
// content never changes once stored.
func (a *Archive) Put(r *snapshot.Run) error {
	if !runIDRe.MatchString(r.RunID) {
		return os.ErrInvalid
	}
	sdir := filepath.Join(a.dir, r.Suite)
	if err := os.MkdirAll(sdir, 0o700); err != nil {
		return err
	}
	p := filepath.Join(sdir, r.RunID+".json")
	if _, err := os.Stat(p); err == nil {
		return nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Runs returns a suite's stored runs, newest first, after removing any past
// retention.
func (a *Archive) Runs(suite string, now time.Time) []*snapshot.Run {
	sdir := filepath.Join(a.dir, suite)
	entries, err := os.ReadDir(sdir)
	if err != nil {
		return nil
	}
	var runs []*snapshot.Run
	for _, e := range entries {
		data, err := bounded.ReadFile(filepath.Join(sdir, e.Name()), snapshot.MaxFileBytes)
		if err != nil {
			continue
		}
		var r snapshot.Run
		if json.Unmarshal(data, &r) != nil || r.Suite != suite || !runIDRe.MatchString(r.RunID) {
			continue
		}
		runs = append(runs, &r)
	}
	// Newest first. Two runs can share a completion time when a source was
	// rewritten in place; the one collected later supersedes the other.
	sort.Slice(runs, func(i, j int) bool {
		ci, cj := completed(runs[i]), completed(runs[j])
		if !ci.Equal(cj) {
			return ci.After(cj)
		}
		if runs[i].Collected != runs[j].Collected {
			return runs[i].Collected > runs[j].Collected
		}
		return runs[i].RunID > runs[j].RunID
	})
	var keep []*snapshot.Run
	for i, r := range runs {
		if i >= MaxRunsKept || now.Sub(completed(r)) > RunRetention {
			os.Remove(filepath.Join(sdir, r.RunID+".json"))
			continue
		}
		keep = append(keep, r)
	}
	return keep
}

func completed(r *snapshot.Run) time.Time {
	if r.Completed == nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, *r.Completed)
	return t
}

// LoadAttempts reads the last attempts.
func (a *Archive) LoadAttempts() Attempts {
	out := Attempts{}
	data, err := bounded.ReadFile(filepath.Join(a.dir, "attempts.json"), 64<<10)
	if err == nil {
		json.Unmarshal(data, &out)
	}
	return out
}

// SaveAttempts writes the last attempts.
func (a *Archive) SaveAttempts(at Attempts) error {
	data, err := json.Marshal(at)
	if err != nil {
		return err
	}
	tmp := filepath.Join(a.dir, ".attempts.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, "attempts.json"))
}

// Fingerprints remembers each source's size and modification time when it
// was last collected, so an unchanged source is not parsed again.
type Fingerprints map[string]string

// LoadFingerprints reads the fingerprints.
func (a *Archive) LoadFingerprints() Fingerprints {
	out := Fingerprints{}
	data, err := bounded.ReadFile(filepath.Join(a.dir, "fingerprints.json"), 64<<10)
	if err == nil {
		json.Unmarshal(data, &out)
	}
	return out
}

// SaveFingerprints writes the fingerprints.
func (a *Archive) SaveFingerprints(f Fingerprints) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	tmp := filepath.Join(a.dir, ".fingerprints.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, "fingerprints.json"))
}
