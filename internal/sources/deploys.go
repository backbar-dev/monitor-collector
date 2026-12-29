package sources

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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

// Limits on the deploy sources.
const (
	MaxHistoryBytes = 64 << 10
	MaxJournalBytes = 8 << 20
	MaxDeployments  = 50
)

var (
	historyRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) (\S+)$`)
	releaseRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Deploy outcomes in the log, recognised only from these exact messages of
// vps-deploy and its engine. Any other journal line is ignored. They stand
// only for a deploy without a record of its own (deployRecords).
var journalOutcomes = []struct {
	re      *regexp.Regexp
	outcome string
}{
	{regexp.MustCompile(`^vps-deploy-probes: (\d{1,3}) site\(s\) answered as their access rules declare\.$`), "live, probes passed"},
	{regexp.MustCompile(`^vps-deployd?: .*; the deploy changed no hook and no data the previous release cannot read; rolling back to the previous release `), "rolled back"},
	{regexp.MustCompile(`^vps-deploy: the post-deploy probes failed and the previous release is live again`), "rolled back"},
	{regexp.MustCompile(`^vps-deploy: the deploy is live, but the post-deploy probes failed`), "live, probes failed"},
	{regexp.MustCompile(`^vps-deploy: compose up --wait failed again`), "containers did not start"},
	{regexp.MustCompile(`^vps-deploy: [0-9a-f]{7} is already deployed; recreating its containers\.$`), "recreated"},
}

type journalEvent struct {
	at      time.Time
	outcome string
	sites   *int
}

// ParseDeployments reads the release tree's switch history and the deploy
// journal (journalctl -o json for auto-deploy.service and vps-deploy), and
// joins each switch to the engine's own record of that deploy. Without one,
// it takes the outcome logged within 30 minutes and before the next switch: a
// later release's success is never an earlier one's.
func ParseDeployments(historyPath, journalPath string, publishReleases bool, now time.Time) (*snapshot.Deployments, error) {
	d := &snapshot.Deployments{
		Schema:      snapshot.Schema,
		Kind:        snapshot.KindDeployments,
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Status:      snapshot.Measured,
		Source:      "release switch history and deploy journal",
		ReleaseIDs:  "withheld",
		Deployments: []snapshot.Deployment{},
	}
	if publishReleases {
		d.ReleaseIDs = "published"
	}
	if historyPath == "" {
		d.Status = snapshot.NotMeasured
		return d, nil
	}
	data, err := bounded.ReadFile(historyPath, MaxHistoryBytes)
	if err != nil {
		return nil, err
	}
	type sw struct {
		at  time.Time
		rel string
	}
	var switches []sw
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		m := historyRe.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			return nil, fmt.Errorf("%w: deploy history line", ErrMalformed)
		}
		at, err := time.Parse(time.RFC3339, m[1])
		if err != nil {
			return nil, fmt.Errorf("%w: deploy history time", ErrMalformed)
		}
		rel := filepath.Base(m[2])
		if !releaseRe.MatchString(rel) {
			return nil, fmt.Errorf("%w: deploy history release", ErrMalformed)
		}
		switches = append(switches, sw{at, rel})
	}

	var events []journalEvent
	if journalPath != "" {
		events, err = readJournal(journalPath)
		if err != nil {
			return nil, err
		}
	}

	sort.Slice(switches, func(i, j int) bool { return switches[i].at.After(switches[j].at) })
	if len(switches) > MaxDeployments {
		switches = switches[:MaxDeployments]
	}
	records := deployRecords(filepath.Join(filepath.Dir(historyPath), "journal"))
	for i, s := range switches {
		end := s.at.Add(30 * time.Minute)
		if i > 0 && switches[i-1].at.Before(end) {
			end = switches[i-1].at
		}
		dep := snapshot.Deployment{
			At:           s.at.UTC().Format(time.RFC3339),
			Outcome:      "outcome not recorded",
			Interruption: snapshot.Gap(snapshot.NotMeasured, "s", "load probe", "No load probe ran during this deploy."),
		}
		if publishReleases {
			dep.Release = snapshot.S(s.rel[:12])
		}
		for _, e := range events {
			if !e.at.Before(s.at) && e.at.Before(end) {
				dep.Outcome = e.outcome
				dep.SitesAnswered = e.sites
				break
			}
		}
		if journalPath == "" {
			dep.Outcome = "outcome not collected"
		}
		for _, r := range records {
			// The history's times are whole seconds.
			if r.NewHead == s.rel && r.Switched && !s.at.Before(r.Started.Truncate(time.Second)) && !s.at.After(r.Updated) {
				dep.Outcome = r.outcome()
			}
		}
		if dep.Outcome != "live, probes passed" {
			dep.SitesAnswered = nil
		}
		d.Deployments = append(d.Deployments, dep)
	}
	return d, nil
}

// deployRecord is the part read of the deploy engine's record of one deploy
// (Machine, deployd/internal/journal): one JSON file for each.
type deployRecord struct {
	Started  time.Time `json:"started"`
	Updated  time.Time `json:"updated"`
	State    string    `json:"state"`
	NewHead  string    `json:"new_head"`
	Switched bool      `json:"switched"`
	HooksRun bool      `json:"hooks_run"`
	StackUp  bool      `json:"stack_up"`
	ExitCode int       `json:"exit_code"`
}

// The engine's exit codes for a release that is live although a check failed.
const (
	exitLiveChecksFailed  = 6
	exitLiveNotRolledBack = 8
)

// outcome is how the deploy of NewHead ended, in the published words.
func (r deployRecord) outcome() string {
	switch {
	case r.State == "committed", r.State == "failed" && r.ExitCode == 0:
		// The engine keeps "failed" when only its own record could not be closed.
		return "live, probes passed"
	case r.State == "rolled-back":
		return "rolled back"
	case r.State != "failed" && r.State != "interrupted" && r.State != "needs-attention":
		return "outcome not recorded" // still running
	case r.HooksRun && !r.StackUp:
		return "containers did not start"
	case r.StackUp && (r.ExitCode == exitLiveChecksFailed || r.ExitCode == exitLiveNotRolledBack):
		return "live, probes failed"
	}
	return "the deploy did not finish"
}

const maxDeployRecords = 200

// deployRecords reads the engine's records. One that cannot be read is left
// out, and its deploy then has only what the log says.
func deployRecords(dir string) []deployRecord {
	entries, _ := os.ReadDir(dir)
	var out []deployRecord
	for _, e := range entries {
		if len(out) >= maxDeployRecords || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		var r deployRecord
		if data, err := bounded.ReadFile(filepath.Join(dir, e.Name()), 2<<20); err == nil && json.Unmarshal(data, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func readJournal(path string) ([]journalEvent, error) {
	data, err := bounded.ReadFile(path, MaxJournalBytes)
	if err != nil {
		return nil, err
	}
	var out []journalEvent
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 256<<10)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if json.Unmarshal(line, &rec) != nil {
			return nil, fmt.Errorf("%w: journal line is not JSON", ErrMalformed)
		}
		msg, _ := rec["MESSAGE"].(string)
		ts, _ := rec["__REALTIME_TIMESTAMP"].(string)
		us, err := strconv.ParseInt(ts, 10, 64)
		if msg == "" || err != nil {
			continue
		}
		for _, o := range journalOutcomes {
			m := o.re.FindStringSubmatch(msg)
			if m == nil {
				continue
			}
			ev := journalEvent{at: time.UnixMicro(us).UTC(), outcome: o.outcome}
			if len(m) > 1 {
				if n, err := strconv.Atoi(m[1]); err == nil {
					ev.sites = &n
				}
			}
			out = append(out, ev)
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at.Before(out[j].at) })
	return out, nil
}

// BackupAge is one service's last successful backup, from backup.sh's
// stamp files (Unix seconds).
type BackupAge struct {
	Service string
	Last    time.Time
	Found   bool
}

var epochRe = regexp.MustCompile(`^\d{9,11}$`)

// ReadBackups reads the stamp of each allowlisted service.
func ReadBackups(dir string, services []string) ([]BackupAge, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	var out []BackupAge
	for _, s := range services {
		b := BackupAge{Service: s}
		data, err := bounded.ReadFile(filepath.Join(dir, s), 32)
		if err == nil {
			v := strings.TrimSpace(string(data))
			if epochRe.MatchString(v) {
				n, _ := strconv.ParseInt(v, 10, 64)
				b.Last, b.Found = time.Unix(n, 0).UTC(), true
			}
		}
		out = append(out, b)
	}
	return out, nil
}
