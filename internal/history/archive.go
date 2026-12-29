package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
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

// Entry is what the index needs to know of one stored run. A stored run
// never changes, so its entry is worked out once and kept.
type Entry struct {
	RunID       string          `json:"run_id"`
	Completed   *string         `json:"completed"`
	Collected   string          `json:"collected"`
	Outcome     string          `json:"outcome"`
	Counts      snapshot.Counts `json:"counts"`
	TargetClass string          `json:"target_class"`
	// Change is the difference from the run ChangeFrom names ("" for none).
	Change     *snapshot.Change `json:"change,omitempty"`
	ChangeFrom string           `json:"change_from,omitempty"`
}

// Archive keeps each suite's published runs, by their immutable IDs, and the
// last attempt to read each suite, in the private state folder.
type Archive struct {
	dir     string
	entries map[string]Entry // by run ID
	changed bool
}

// Attempts is the last attempt per suite.
type Attempts map[string]snapshot.Attempt

// OpenArchive opens (and creates) the archive under stateDir.
func OpenArchive(stateDir string) (*Archive, error) {
	dir := filepath.Join(stateDir, "runs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	a := &Archive{dir: dir, entries: map[string]Entry{}}
	if data, err := bounded.ReadFile(filepath.Join(dir, entriesFile), 8<<20); err == nil {
		if json.Unmarshal(data, &a.entries) != nil || a.entries == nil {
			a.entries = map[string]Entry{}
		}
	}
	return a, nil
}

const entriesFile = "entries.json"

// Run reads one stored run.
func (a *Archive) Run(suite, id string) *snapshot.Run {
	if !runIDRe.MatchString(id) {
		return nil
	}
	data, err := bounded.ReadFile(filepath.Join(a.dir, suite, id+".json"), snapshot.MaxFileBytes)
	if err != nil {
		return nil
	}
	var r snapshot.Run
	if json.Unmarshal(data, &r) != nil || r.Suite != suite || r.RunID != id {
		return nil
	}
	return &r
}

// Entries returns a suite's stored runs, newest first, after removing any
// past retention. It reads only the runs it has not seen before.
func (a *Archive) Entries(suite string, now time.Time) []Entry {
	files, err := os.ReadDir(filepath.Join(a.dir, suite))
	if err != nil {
		return nil
	}
	var list []Entry
	for _, f := range files {
		id, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok || !strings.HasPrefix(id, suite+"-") || !runIDRe.MatchString(id) {
			continue
		}
		e, seen := a.entries[id]
		if !seen {
			r := a.Run(suite, id)
			if r == nil {
				continue
			}
			e = Entry{RunID: id, Completed: r.Completed, Collected: r.Collected, Outcome: r.Outcome, Counts: r.Counts, TargetClass: r.TargetClass}
			a.entries[id], a.changed = e, true
		}
		list = append(list, e)
	}
	// Newest first. Two runs can share a completion time when a source was
	// rewritten in place; the one collected later supersedes the other.
	sort.Slice(list, func(i, j int) bool {
		ci, cj := completed(list[i].Completed), completed(list[j].Completed)
		if !ci.Equal(cj) {
			return ci.After(cj)
		}
		if list[i].Collected != list[j].Collected {
			return list[i].Collected > list[j].Collected
		}
		return list[i].RunID > list[j].RunID
	})
	var keep []Entry
	for i, e := range list {
		if i >= MaxRunsKept || now.Sub(completed(e.Completed)) > RunRetention {
			os.Remove(filepath.Join(a.dir, suite, e.RunID+".json"))
			delete(a.entries, e.RunID)
			a.changed = true
			continue
		}
		keep = append(keep, e)
	}
	return keep
}

// Change is the difference between a suite's two newest runs.
func (a *Archive) Change(suite string, list []Entry, texts func() *snapshot.CheckCatalogue) *snapshot.Change {
	if len(list) == 0 {
		return snapshot.Compare(nil, nil, nil)
	}
	from := ""
	if len(list) > 1 {
		from = list[1].RunID
	}
	e := list[0]
	if e.Change != nil && e.ChangeFrom == from {
		return e.Change
	}
	var prev *snapshot.Run
	if from != "" {
		prev = a.Run(suite, from)
	}
	e.Change, e.ChangeFrom = snapshot.Compare(prev, a.Run(suite, e.RunID), texts), from
	a.entries[e.RunID], a.changed = e, true
	return e.Change
}

// SaveEntries keeps what Entries and Change worked out.
func (a *Archive) SaveEntries() error {
	if !a.changed {
		return nil
	}
	return a.save(entriesFile, a.entries)
}

func (a *Archive) save(name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Join(a.dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, name))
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

func completed(at *string) time.Time {
	if at == nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, *at)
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
	return a.save("attempts.json", at)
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
	return a.save("fingerprints.json", f)
}
