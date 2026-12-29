package details

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Who changed the packages.
const (
	ByUnattended = "unattended-upgrades"
	ByMachine    = "machine"
	ByPerson     = "person"
	ByUnknown    = "unknown"
)

// Bounds on apt's history.
const (
	maxHistoryFiles = 30
	maxHistoryFile  = 8 << 20
	maxHistoryBytes = 32 << 20 // of one file, once unpacked
	maxHistoryLine  = 1 << 20
	maxRuns         = 400
	maxChanges      = 6000
	mergeGap        = 30 * time.Minute
	stillRunning    = 6 * time.Hour
	keepStarts      = 400 * 24 * time.Hour
	maxAppChanges   = 500
)

var actions = map[string]string{"Install": "installed", "Upgrade": "upgraded", "Remove": "removed", "Purge": "removed",
	"Downgrade": "downgraded", "Reinstall": "reinstalled"}

var changeRe = regexp.MustCompile(`([a-z0-9][a-z0-9+.-]{1,127}):([a-z0-9][a-z0-9-]{1,19}) \(([^)]*)\)`)

type step struct {
	start, end time.Time
	by         string
	failed     bool
	changes    []snapshot.PackageChange
}

// actor is who ran apt, from its command line and from whether apt recorded
// a person's request. Neither text is kept.
func actor(command string, requested bool) string {
	// Only the program counts: a person can name any package or option.
	words := strings.Fields(command)
	if len(words) > 1 && strings.HasPrefix(filepath.Base(words[0]), "python3") {
		words = words[1:]
	}
	program := ""
	if len(words) > 0 {
		program = filepath.Base(words[0])
	}
	arguments := strings.Join(words[min(1, len(words)):], " ")
	switch {
	case program == "unattended-upgrade" || program == "unattended-upgrades":
		return ByUnattended
	// Ansible's apt module, which every play of Machine uses, always sets
	// both options; Machine's trim tool sets its own.
	case program == "apt-get" && strings.Contains(arguments, "Dpkg::Options::=--force-confdef") && strings.Contains(arguments, "Dpkg::Options::=--force-confold"),
		program == "apt-get" && strings.HasPrefix(arguments, "purge --autoremove -y -q --no-install-recommends"):
		return ByMachine
	case requested:
		return ByPerson
	}
	return ByUnknown
}

func parseHistory(r io.Reader) ([]step, error) {
	var out []step
	var cur step
	undated := false
	command, requested := "", false
	const layout = "2006-01-02  15:04:05"
	flush := func() {
		if !cur.start.IsZero() && len(cur.changes) > 0 {
			cur.by = actor(command, requested)
			out = append(out, cur)
		}
		undated = undated || cur.start.IsZero() && len(cur.changes) > 0
		cur, command, requested = step{}, "", false
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), maxHistoryLine)
	for sc.Scan() {
		key, val, ok := strings.Cut(sc.Text(), ": ")
		if !ok {
			continue
		}
		switch key {
		case "Start-Date":
			flush()
			if t, err := time.ParseInLocation(layout, val, time.Local); err == nil {
				cur.start = t.UTC()
			}
		case "End-Date":
			if t, err := time.ParseInLocation(layout, val, time.Local); err == nil {
				cur.end = t.UTC()
			}
		case "Commandline":
			command = val
		case "Requested-By":
			requested = true
		case "Error":
			cur.failed = true
		default:
			action, ok := actions[key]
			if !ok {
				continue
			}
			for _, m := range changeRe.FindAllStringSubmatch(val, -1) {
				c := snapshot.PackageChange{Package: m[1], Architecture: m[2], Action: action}
				v := strings.Split(m[3], ", ")
				first := match(versionRe, v[0])
				switch action {
				case "upgraded", "downgraded":
					c.From = first
					if len(v) > 1 {
						c.To = match(versionRe, v[1])
					}
				case "removed":
					c.From = first
				case "reinstalled":
					c.From, c.To = first, first
				default:
					c.To = first
				}
				cur.changes = append(cur.changes, c)
			}
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return out, err
	}
	if undated {
		return out, errors.New("a change in apt's history has no time")
	}
	return out, nil
}

// historyFiles are apt's history files, newest first. An error means that the
// folder could not be read, not that there is no history.
func (s Source) historyFiles() (files []string, more bool, err error) {
	dir := s.path("/var/log/apt")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	number := func(p string) int {
		n, _ := strconv.Atoi(strings.Trim(strings.TrimSuffix(filepath.Base(p), ".gz"), "abcdefghijklmnopqrstuvwxyz."))
		return n
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "history.log") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	sort.SliceStable(files, func(i, j int) bool { return number(files[i]) < number(files[j]) })
	if len(files) > maxHistoryFiles {
		return files[:maxHistoryFiles], true, nil
	}
	return files, false, nil
}

func readHistoryFile(p string) ([]step, error) {
	f, err := bounded.Open(p, maxHistoryFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(p, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer z.Close()
		r = z
	}
	return parseHistory(bounded.Reader(r, maxHistoryBytes))
}

// hostRuns joins apt's steps into runs, newest first.
func (s Source) hostRuns(starts []int64, restart snapshot.RestartNeeded) snapshot.HostUpdates {
	h := snapshot.HostUpdates{Status: snapshot.Measured, Runs: []snapshot.UpdateRun{}}
	if len(starts) > 0 {
		h.RestartsRecordedSince = s.unix(starts[0])
	}
	var steps []step
	read := 0
	files, more, err := s.historyFiles()
	if err != nil {
		h.Status, h.Reason = snapshot.Unavailable, "apt's history could not be read."
		return h
	}
	if more {
		h.Reason = "Only the newest files of apt's history were read."
	}
	for _, p := range files {
		got, err := readHistoryFile(p)
		if err != nil {
			h.Reason = "Part of apt's history could not be read."
		}
		if err == nil || len(got) > 0 {
			read++
		}
		steps = append(steps, got...)
	}
	if read == 0 {
		h.Status, h.Reason = snapshot.NotMeasured, "apt has recorded no change on this server yet."
		if len(files) > 0 {
			h.Status, h.Reason = snapshot.Unavailable, "apt's history could not be read."
		}
		return h
	}
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].start.Before(steps[j].start) })
	if len(steps) > 0 {
		h.RecordedSince = snapshot.S(steps[0].start.Format(time.RFC3339))
	}
	var runs []step
	for i, st := range steps {
		// apt holds a lock, so only the newest step can still be at work.
		if i == len(steps)-1 && st.end.IsZero() && s.Now.Sub(st.start) < stillRunning {
			continue // still at work
		}
		if n := len(runs); n > 0 {
			last := &runs[n-1]
			if last.by == st.by && !last.end.IsZero() && st.start.Sub(last.end) <= mergeGap {
				last.end, last.failed = st.end, last.failed || st.failed
				last.changes = append(last.changes, st.changes...)
				continue
			}
		}
		runs = append(runs, st)
	}
	changes := 0
	for i := len(runs) - 1; i >= 0; i-- {
		r := runs[i]
		if len(h.Runs) >= maxRuns || changes+len(r.changes) > maxChanges {
			h.RunsLeftOut = i + 1
			break
		}
		changes += len(r.changes)
		sum := sha256.Sum256([]byte(r.start.Format(time.RFC3339) + r.by))
		u := snapshot.UpdateRun{ID: "u-" + hex.EncodeToString(sum[:8]), StartedAt: r.start.Format(time.RFC3339), By: r.by,
			Outcome: "succeeded", Changes: r.changes, Restart: runRestart(r, starts, restart, s),
			Counts: map[string]int{"upgraded": 0, "installed": 0, "removed": 0, "downgraded": 0, "reinstalled": 0}}
		if r.end.IsZero() {
			u.Outcome = "interrupted"
		} else {
			u.FinishedAt = snapshot.S(r.end.Format(time.RFC3339))
		}
		if r.failed {
			u.Outcome = "failed"
		}
		for _, c := range r.changes {
			u.Counts[c.Action]++
		}
		h.Runs = append(h.Runs, u)
	}
	return h
}

// runRestart says whether the server has restarted since r, or waits for a
// restart that r asked for. What cannot be known stays null.
func runRestart(r step, starts []int64, need snapshot.RestartNeeded, s Source) snapshot.RunRestart {
	for i, b := range starts {
		if b > r.start.Unix() {
			x := snapshot.RunRestart{State: snapshot.S("restarted")}
			if i > 0 {
				x.At = s.unix(b)
			}
			return x
		}
	}
	if len(starts) == 0 || need.Needed == nil || (*need.Needed && need.Packages == nil) {
		return snapshot.RunRestart{}
	}
	for _, c := range r.changes {
		if slices.Contains(need.Packages, c.Package) {
			return snapshot.RunRestart{State: snapshot.S("waiting")}
		}
	}
	return snapshot.RunRestart{State: snapshot.S("not needed")}
}

// Starts is every start of the server that the collector has seen, oldest
// first, with the newest one added to the private state.
func (s Source) Starts(boot int64) []int64 {
	p := filepath.Join(s.StateDir, "starts.json")
	var kept []int64
	if data, err := bounded.ReadFile(p, 64<<10); err == nil {
		_ = json.Unmarshal(data, &kept)
	}
	if boot <= 0 {
		return kept
	}
	// The kernel works its start time out from the clock, so the figure can
	// move by a little when the clock is set.
	if n := len(kept); n > 0 && boot-kept[n-1] < 30 {
		return kept
	}
	kept = append(kept, boot)
	for len(kept) > 0 && s.Now.Sub(time.Unix(kept[0], 0)) > keepStarts && len(kept) > 1 {
		kept = kept[1:]
	}
	if data, err := json.Marshal(kept); err == nil {
		if os.WriteFile(p+".tmp", data, 0o600) == nil {
			_ = os.Rename(p+".tmp", p)
		}
	}
	return kept
}

type imageSide struct {
	Digest  string `json:"digest"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Source  string `json:"source"`
}

func (i imageSide) public() snapshot.ImageVersion {
	return snapshot.ImageVersion{Digest: match(digestRe, i.Digest), Version: match(labelRe, i.Version),
		Commit: match(commitRe, i.Commit), CommitURL: CommitURL(i.Source, i.Commit)}
}

type imagesRecord struct {
	Since   int64 `json:"since"`
	Machine struct {
		Release  string `json:"release"`
		Deployed string `json:"deployed"`
	} `json:"machine"`
	Changes []struct {
		At       int64      `json:"at"`
		Service  string     `json:"service"`
		Image    string     `json:"image"`
		From     *imageSide `json:"from"`
		To       imageSide  `json:"to"`
		Release  string     `json:"release"`
		Evidence string     `json:"evidence"`
	} `json:"changes"`
}

const imagesFile = "images.json"

var deployOutcomes = map[string]string{"live, probes passed": "succeeded", "recreated": "succeeded", "rolled back": "rolled back", "rolled back, probes failed": "rolled back",
	"live, probes failed": "failed", "containers did not start": "failed", "the deploy did not finish": "failed"}

// appUpdates also returns how many versions could not be shown.
func (s Source) appUpdates(deps *snapshot.Deployments) (a snapshot.AppUpdates, refused int) {
	a = snapshot.AppUpdates{Status: snapshot.Measured, Changes: []snapshot.AppChange{}}
	var rec imagesRecord
	if _, err := s.readRecord(imagesFile, &rec); err != nil {
		a.Status, a.Reason = snapshot.Unavailable, "The server's image record could not be read."
		if errors.Is(err, fs.ErrNotExist) {
			a.Status, a.Reason = snapshot.NotMeasured, "The server has not recorded its images yet."
		}
		return a, 0
	}
	a.RecordedSince = s.unix(rec.Since)
	outcomes := map[string]string{}
	if deps != nil {
		for _, d := range deps.Deployments { // newest first: the first outcome of a release stands
			if d.Release != nil && outcomes[*d.Release] == "" {
				outcomes[*d.Release] = deployOutcomes[d.Outcome]
			}
		}
	}
	side := func(i imageSide) snapshot.ImageVersion {
		v := i.public()
		if v.Version != nil && !s.Guard.Text("version", *v.Version) {
			v.Version = nil
		}
		if v.Version == nil && i.Version != "" {
			refused++
		}
		return v
	}
	for _, c := range rec.Changes {
		at := s.unix(c.At)
		name, _, _, ok := SplitImage(c.Image)
		if at == nil || !serviceRe.MatchString(c.Service) || !ok || !s.Guard.Text("image", name) || !s.Guard.Text("service", c.Service) {
			a.ChangesLeftOut++
			continue
		}
		x := snapshot.AppChange{At: *at, Service: c.Service, Title: c.Service, Image: name, To: side(c.To),
			Outcome: "not recorded", Evidence: "running containers"}
		if n := s.Apps[c.Service]; n != "" {
			x.App = snapshot.S(n)
		}
		if t := s.Titles[c.Service]; t != "" {
			x.Title = t
		}
		if c.Evidence == "release history" {
			x.Evidence = c.Evidence
		}
		if c.From != nil {
			f := side(*c.From)
			x.From = &f
			if repo := repository(c.To.Source); f.Commit != nil && x.To.Commit != nil && repo != "" && repo == repository(c.From.Source) && *f.Commit != *x.To.Commit {
				x.CompareURL = snapshot.S(repo + "/compare/" + *f.Commit + "..." + *x.To.Commit)
			}
		}
		if commitRe.MatchString(c.Release) {
			x.Release = snapshot.S(c.Release[:12])
			if o := outcomes[c.Release[:12]]; o != "" {
				x.Outcome = o
			}
		}
		a.Changes = append(a.Changes, x)
	}
	sort.SliceStable(a.Changes, func(i, j int) bool { return a.Changes[i].At > a.Changes[j].At })
	if len(a.Changes) > maxAppChanges {
		a.ChangesLeftOut += len(a.Changes) - maxAppChanges
		a.Changes = a.Changes[:maxAppChanges]
	}
	return a, refused
}

// UpdatesKey changes when updates.json would.
func (s Source) UpdatesKey(starts []int64, deps *snapshot.Deployments) string {
	h := sha256.New()
	if deps != nil {
		for _, d := range deps.Deployments {
			if d.Release != nil {
				io.WriteString(h, *d.Release+d.Outcome+";")
			}
		}
	}
	for _, b := range starts {
		io.WriteString(h, strconv.FormatInt(b, 10)+";")
	}
	io.WriteString(h, s.appsKey())
	files, _, _ := s.historyFiles()
	return Fingerprint(append(files, s.path(rebootRequired), s.path(rebootPackages), s.record(imagesFile))...) +
		hex.EncodeToString(h.Sum(nil)[:8])
}

// Updates is what changed on the server and in its apps.
func (s Source) Updates(starts []int64, deps *snapshot.Deployments) snapshot.Updates {
	d := snapshot.Updates{Head: snapshot.NewHead(snapshot.KindUpdates, s.stamp(), "apt's history and the server's image record"),
		Host: s.hostRuns(starts, s.restart())}
	apps, refused := s.appUpdates(deps)
	d.Apps = apps
	if refused > 0 {
		d.Miss("apps.changes.version", fmt.Sprintf("%d versions in the apps' changes cannot be shown.", refused))
	}
	refused = 0
	for _, r := range d.Host.Runs {
		for i := range r.Changes {
			c := &r.Changes[i]
			for _, v := range []**string{&c.From, &c.To} {
				if *v != nil && !s.Guard.Text("version", **v) {
					*v = nil
				}
			}
			if (c.From == nil && c.Action != "installed") || (c.To == nil && c.Action != "removed") {
				refused++
			}
		}
	}
	if refused > 0 {
		d.Miss("host.runs.changes", fmt.Sprintf("%d package changes lack a version, because it could not be read or shown.", refused))
	}
	return d
}
