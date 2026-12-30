// Package timeline keeps the operational timeline: deploys, scheduled jobs,
// the interventions ledger and app updates, as dated events. Each source
// says only what it last saw; the collector keeps the history in its
// private state, so an old failure outlives the single record it came from.
//
// Only derived, fixed values are kept or published: a kind, an outcome, a
// time, an allowlisted app name, a release prefix when release identifiers
// are published, and a fixed sentence for a failure. A job's own failure
// text, and the ledger's person, detail and boot ID, are never read into
// the state.
package timeline

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Bounds and retention.
const (
	MaxJobBytes          = 16 << 10
	MaxLedgerBytes       = 4 << 20
	MaxLedgerLine        = 4 << 10
	MaxStored            = 5000
	FailureRetention     = 400 * 24 * time.Hour
	SuccessRetention     = 30 * 24 * time.Hour
	MaxFailuresPublished = 500
	MaxOthersPublished   = 500
	ClockSkew            = 5 * time.Minute
)

// Outcomes.
const (
	Succeeded   = "succeeded"
	Failed      = "failed"
	RolledBack  = "rolled back"
	Held        = "held"
	Recorded    = "recorded"
	NotRecorded = "not recorded"
)

// Jobs maps each allowlisted scheduled job (the unit, as vps-job-result
// names its file) to its kind on the timeline.
var Jobs = map[string]string{
	"backup.service":            "backup",
	"backup-verify.service":     "backup check",
	"restore-drill.service":     "restore drill",
	"vps-host-apply.service":    "host maintenance",
	"apt-daily-upgrade.service": "security updates",
	"vuln-scan.service":         "vulnerability scan",
	"vps-host-audit.service":    "Host audit",
	"vps-cis-scan.service":      "CIS scan",
	"vps-conformance.service":   "conformance check",
}

// InterventionKinds are the ledger's fixed kinds (Machine's vps-intervention).
var InterventionKinds = map[string]bool{
	"host-apply-notes-done": true, "host-apply-retry": true, "host-apply-hold": true, "deploy-by-hand": true,
	"rollback-by-hand": true, "site-play": true, "site-lock-force": true, "unclean-boot": true,
}

// Skipped reports whether systemd did not start the job, because a condition
// of its own was not met. That is not a failure: the job runs again when it is
// next due.
func Skipped(result string) bool { return result == "exec-condition" || result == "condition" }

// JobReason is the fixed sentence for a failed or skipped run, chosen by systemd's
// result alone; the job's own failure text is never used.
func JobReason(result string) string {
	switch result {
	case "exec-condition":
		return "The job was skipped, because the server was busy with another task or did not need it. It runs again when it is next due."
	case "condition":
		return "The job was skipped, because this server does not need it or was not ready for it."
	case "exit-code":
		return "The job ended with an error."
	case "timeout":
		return "The job ran past its time limit and was stopped."
	case "oom-kill":
		return "The job was stopped because it ran out of memory."
	case "signal", "core-dump":
		return "The job was stopped before it finished."
	case "start-limit-hit":
		return "The job could not be started."
	}
	return "The job did not succeed."
}

// Stored is one event as kept in the state, unmerged.
type Stored struct {
	ID      string    `json:"id"`
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Detail  string    `json:"detail,omitempty"`
	Outcome string    `json:"outcome"`
	App     string    `json:"app,omitempty"`
	Release string    `json:"release,omitempty"`
	EvKind  string    `json:"evidence_kind"`
	Ref     string    `json:"ref,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}

func (s Stored) failure() bool {
	return s.Outcome == Failed || s.Outcome == RolledBack || s.Outcome == Held
}

// State is the timeline's private state.
type State struct {
	Events []Stored `json:"events"`
	// Revisions is the last revision seen per app, for app updates.
	Revisions map[string]string `json:"revisions"`
	path      string
	byID      map[string]int
	hmacKey   []byte
}

// Load reads the state from stateDir, or starts an empty one.
func Load(stateDir string) *State {
	st := &State{path: filepath.Join(stateDir, "timeline.json"), Revisions: map[string]string{}}
	if data, err := bounded.ReadFile(st.path, 16<<20); err == nil {
		_ = json.Unmarshal(data, st)
	}
	if st.Revisions == nil {
		st.Revisions = map[string]string{}
	}
	st.byID = map[string]int{}
	for i, e := range st.Events {
		st.byID[e.ID] = i
	}
	return st
}

// Save writes the state atomically.
func (st *State) Save() error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, st.path)
}

func eventID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return "e-" + hex.EncodeToString(sum[:8])
}

// add keeps an event unless it is in the future or already kept; a later
// sighting of the same event updates its outcome (a deploy's outcome can
// arrive after its switch).
func (st *State) add(e Stored, now time.Time) {
	if e.At.After(now.Add(ClockSkew)) || e.At.IsZero() {
		return
	}
	e.At = e.At.UTC().Truncate(time.Second)
	if i, ok := st.byID[e.ID]; ok {
		st.Events[i] = e
		return
	}
	st.byID[e.ID] = len(st.Events)
	st.Events = append(st.Events, e)
}

// Deploys records each switch of the live release.
func (st *State) Deploys(deps *snapshot.Deployments, now time.Time) {
	if deps == nil {
		return
	}
	for _, d := range deps.Deployments {
		at, err := time.Parse(time.RFC3339, d.At)
		if err != nil {
			continue
		}
		e := Stored{ID: eventID("deploy", d.At), At: at, Kind: "deploy", EvKind: "deploy record", Outcome: NotRecorded}
		switch d.Outcome {
		case "live, probes passed", "recreated":
			e.Outcome = Succeeded
		case "rolled back":
			e.Outcome, e.Reason = RolledBack, "The new release did not pass its checks, so the previous release was restored."
		case "rolled back, probes failed":
			e.Outcome, e.Reason = RolledBack, "The previous release was restored, but a site did not answer its checks then either."
		case "live, probes failed":
			e.Outcome, e.Reason = Failed, "The new release went live, but a site did not answer its checks."
		case "containers did not start":
			e.Outcome, e.Reason = Failed, "The new release's containers did not start."
		case "the deploy did not finish":
			e.Outcome, e.Reason = Failed, "The server switched to the new release, but the deployment stopped before it was complete. Some or all apps may still run the version before it."
		}
		if d.Release != nil {
			e.Release, e.Ref = *d.Release, *d.Release
		}
		st.add(e, now)
	}
}

var unitRe = regexp.MustCompile(`^[a-z0-9-]+\.service$`)

type jobRecord struct {
	Unit        string `json:"unit"`
	LastAttempt int64  `json:"last_attempt"`
	Finished    int64  `json:"finished"`
	Result      string `json:"result"`
}

// Jobs records the last run of each allowlisted scheduled job. It returns
// false when the folder could not be read.
func (st *State) Jobs(dir string, now time.Time) bool {
	if _, err := os.Stat(dir); err != nil {
		return false
	}
	for unit, kind := range Jobs {
		data, err := bounded.ReadFile(filepath.Join(dir, unit+".json"), MaxJobBytes)
		if err != nil {
			continue
		}
		var r jobRecord
		if json.Unmarshal(data, &r) != nil || r.Unit != unit || !unitRe.MatchString(r.Unit) || r.LastAttempt <= 0 {
			continue
		}
		at := time.Unix(r.LastAttempt, 0)
		if r.Finished >= r.LastAttempt {
			at = time.Unix(r.Finished, 0)
		}
		e := Stored{ID: eventID("job", unit, strconv.FormatInt(r.LastAttempt, 10)), At: at, Kind: kind, EvKind: "job record", Outcome: Succeeded}
		if Skipped(r.Result) {
			e.Outcome, e.Reason = Recorded, JobReason(r.Result)
		} else if r.Result != "success" {
			e.Outcome, e.Reason = Failed, JobReason(r.Result)
		}
		st.add(e, now)
	}
	return true
}

// Interventions records each line of the ledger by its time and kind only.
// It returns whether the ledger was read, and whether older entries were
// left unread because the ledger is longer than MaxLedgerBytes, in which
// case only its last MaxLedgerBytes are read, from the first whole line.
func (st *State) Interventions(path string, now time.Time) (ok, truncated bool) {
	key, err := st.key()
	if err != nil {
		return false, false
	}
	data, truncated, err := tail(path, MaxLedgerBytes)
	if err != nil {
		return false, false
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), MaxLedgerBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 || len(line) > MaxLedgerLine {
			continue
		}
		var l struct {
			Time string `json:"time"`
			Kind string `json:"kind"`
		}
		if json.Unmarshal(line, &l) != nil || !InterventionKinds[l.Kind] {
			continue
		}
		at, err := time.Parse(time.RFC3339, l.Time)
		if err != nil {
			continue
		}
		// The ID is a keyed hash of the line itself, so rotating or cutting
		// the ledger never lists an intervention twice, and the ID cannot be
		// worked back to the person the line names.
		st.add(Stored{ID: st.lineID(key, l.Time, l.Kind, line), At: at, Kind: "intervention",
			Detail: l.Kind, Outcome: Recorded, EvKind: "interventions ledger"}, now)
	}
	return true, truncated
}

// lineID is "e-" and 16 hex of HMAC-SHA256, under the state's own key, of
// an intervention's time, kind and raw line.
func (st *State) lineID(key []byte, at, kind string, line []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(at))
	m.Write([]byte{0x1f})
	m.Write([]byte(kind))
	m.Write([]byte{0x1f})
	m.Write(line)
	return "e-" + hex.EncodeToString(m.Sum(nil)[:8])
}

// key is the per-host key for intervention IDs, made once and kept in the
// private state folder (0600). An existing key file that cannot be read or
// has the wrong length is never replaced: the ledger is then not read, so
// no intervention is listed twice under a new ID.
func (st *State) key() ([]byte, error) {
	if st.hmacKey != nil {
		return st.hmacKey, nil
	}
	p := filepath.Join(filepath.Dir(st.path), "timeline.key")
	k, err := bounded.ReadFile(p, 64)
	switch {
	case err == nil && len(k) == 32:
		st.hmacKey = k
		return k, nil
	case err == nil || !errors.Is(err, fs.ErrNotExist):
		return nil, errors.New("timeline: the intervention key file is damaged")
	}
	k = make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, k, 0o600); err != nil {
		return nil, err
	}
	st.hmacKey = k
	return k, nil
}

// tail reads a regular file whole when it is at most limit bytes, or else
// its last limit bytes from the first whole line, and says which.
func tail(path string, limit int64) ([]byte, bool, error) {
	f, err := bounded.Open(path, 1<<40)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if info.Size() <= limit {
		data, err := io.ReadAll(io.LimitReader(f, limit))
		return data, false, err
	}
	// Read one byte before the cut too: when it ends a line, the first line
	// read is whole and is kept; otherwise the first line was cut and is
	// dropped.
	if _, err := f.Seek(info.Size()-limit-1, io.SeekStart); err != nil {
		return nil, false, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 {
		return nil, true, err
	}
	if data[0] == '\n' {
		return data[1:], true, nil
	}
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		return data[i+1:], true, nil
	}
	return nil, true, nil
}

// AppVersions records an app update when an app's revision differs from
// the one seen before. The first sighting is not an update. The revision is
// published only when publish is true; the event's ID never derives from it.
func (st *State) AppVersions(revs map[string]string, publish bool, now time.Time) {
	for app, rev := range revs {
		if rev == "" {
			continue
		}
		prev, seen := st.Revisions[app]
		st.Revisions[app] = rev
		if !seen || prev == rev || prev == "" {
			continue
		}
		e := Stored{ID: eventID("app", app, now.UTC().Format(time.RFC3339)), At: now, Kind: "app updated",
			Outcome: Succeeded, App: app, EvKind: "collector observation"}
		if publish {
			e.Release, e.Ref = rev, rev
		}
		st.add(e, now)
	}
}

// Prune drops what retention no longer keeps, so the state stays bounded.
func (st *State) Prune(now time.Time) {
	kept := st.Events[:0]
	for _, e := range st.Events {
		age := now.Sub(e.At)
		if (e.failure() && age <= FailureRetention) || (!e.failure() && age <= SuccessRetention) {
			kept = append(kept, e)
		}
	}
	// Over the cap, the oldest events that are not failures go first.
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].failure() != kept[j].failure() {
			return kept[i].failure()
		}
		return kept[i].At.After(kept[j].At)
	})
	if len(kept) > MaxStored {
		kept = kept[:MaxStored]
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].At.After(kept[j].At) })
	st.Events = kept
	st.byID = map[string]int{}
	for i, e := range st.Events {
		st.byID[e.ID] = i
	}
}

// Publish returns the events to publish, newest first: every failure within
// its retention (up to MaxFailuresPublished), and the other events within
// theirs, with consecutive successes of one kind and app on one UTC day
// merged into one event with a count.
//
// Release prefixes are published only while publishReleases is true, so a
// withdrawn choice withdraws them from every kept event too.
func (st *State) Publish(now time.Time, publishReleases bool) []snapshot.Event {
	var fails, others []Stored
	for _, e := range st.Events {
		if e.At.After(now.Add(ClockSkew)) {
			continue
		}
		if e.failure() {
			if now.Sub(e.At) <= FailureRetention {
				fails = append(fails, e)
			}
		} else if now.Sub(e.At) <= SuccessRetention {
			others = append(others, e)
		}
	}
	byTimeDesc := func(xs []Stored) {
		sort.SliceStable(xs, func(i, j int) bool { return xs[i].At.After(xs[j].At) })
	}
	byTimeDesc(fails)
	if len(fails) > MaxFailuresPublished {
		fails = fails[:MaxFailuresPublished]
	}
	// Merge in time order across all events, so a failure between two
	// successes keeps them apart.
	all := append(append([]Stored{}, fails...), others...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].At.Before(all[j].At) })
	type group struct {
		first, last Stored
		count       int
	}
	var groups []*group
	open := map[string]*group{}
	for _, e := range all {
		key := e.Kind + "\x1f" + e.App
		if e.Outcome != Succeeded {
			delete(open, key)
			groups = append(groups, &group{first: e, last: e, count: 1})
			continue
		}
		if g := open[key]; g != nil && g.last.At.UTC().Format("2006-01-02") == e.At.UTC().Format("2006-01-02") {
			g.last, g.count = e, g.count+1
			continue
		}
		g := &group{first: e, last: e, count: 1}
		open[key] = g
		groups = append(groups, g)
	}
	out := []snapshot.Event{}
	nonFail := 0
	for i := len(groups) - 1; i >= 0; i-- {
		g := groups[i]
		e := g.last
		if !e.failure() {
			nonFail++
			if nonFail > MaxOthersPublished {
				continue
			}
		}
		ev := snapshot.Event{ID: g.first.ID, At: e.At.Format(time.RFC3339), Count: g.count, Kind: e.Kind,
			Outcome: e.Outcome, Evidence: snapshot.EventEvidence{Kind: e.EvKind}}
		if g.count > 1 {
			ev.FirstAt = snapshot.S(g.first.At.Format(time.RFC3339))
		}
		if e.Detail != "" {
			ev.Detail = snapshot.S(e.Detail)
		}
		if e.App != "" {
			ev.App = snapshot.S(e.App)
		}
		if e.Release != "" && publishReleases {
			ev.Release = snapshot.S(e.Release)
		}
		if e.Ref != "" && publishReleases {
			ev.Evidence.Ref = snapshot.S(e.Ref)
		}
		if e.Reason != "" {
			ev.Reason = snapshot.S(e.Reason)
		}
		out = append(out, ev)
	}
	return out
}
