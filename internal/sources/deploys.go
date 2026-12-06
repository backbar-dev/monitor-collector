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

// Deploy outcomes, recognised only from these exact messages of
// vps-deploy. Any other journal line is ignored.
var journalOutcomes = []struct {
	re      *regexp.Regexp
	outcome string
}{
	{regexp.MustCompile(`^vps-deploy-probes: (\d{1,3}) site\(s\) answered as their access rules declare\.$`), "live, probes passed"},
	{regexp.MustCompile(`^vps-deploy: the probes failed and the deploy changed no image or hook; rolling back`), "rolled back"},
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
// joins each switch to the outcome logged within 30 minutes of it.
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
	for _, s := range switches {
		dep := snapshot.Deployment{
			At:           s.at.UTC().Format(time.RFC3339),
			Outcome:      "outcome not recorded",
			Interruption: snapshot.Gap(snapshot.NotMeasured, "s", "load probe", "No load probe ran during this deploy."),
		}
		if publishReleases {
			dep.Release = snapshot.S(s.rel[:12])
		}
		for _, e := range events {
			if !e.at.Before(s.at.Add(-2*time.Minute)) && e.at.Before(s.at.Add(30*time.Minute)) {
				dep.Outcome = e.outcome
				dep.SitesAnswered = e.sites
				break
			}
		}
		if journalPath == "" {
			dep.Outcome = "outcome not collected"
		}
		d.Deployments = append(d.Deployments, dep)
	}
	return d, nil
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
