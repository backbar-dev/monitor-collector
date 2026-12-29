package sources

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Limits on the smaller sources.
const (
	MaxConformanceBytes = 1 << 20
	MaxLiveStateBytes   = 64 << 10
	MaxChecks           = 200
)

var timerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9@._-]{0,79}\.timer$`)

type conformanceFile struct {
	Checked *int `json:"checked"`
	Failed  *int `json:"failed"`
	Results []struct {
		Timer  string `json:"timer"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	} `json:"results"`
	Time *int64 `json:"time"`
}

// DetailWithheld starts what a run with details says was withheld. The
// collector takes it out where it publishes them.
const DetailWithheld = "Each check's detail is kept on the host for operators."

// MaxDetail bounds a check's own words.
const MaxDetail = 400

// detail is a check's own words, bounded and on one line, or nil.
func detail(s string) *string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return nil
	}
	if r := []rune(s); len(r) > MaxDetail {
		s = string(r[:MaxDetail])
	}
	return &s
}

// ParseConformance reads vps-conformance's last.json. The marker paths stay
// on the host. Each check's detail is stored with the run, and the
// collector publishes it only with the details and after the leak check.
func ParseConformance(path, targetClass string, now time.Time) (*snapshot.Run, error) {
	data, err := bounded.ReadFile(path, MaxConformanceBytes)
	if err != nil {
		return nil, err
	}
	var c conformanceFile
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if c.Time == nil || c.Checked == nil || c.Failed == nil || len(c.Results) > MaxChecks {
		return nil, fmt.Errorf("%w: conformance result lacks its time, counts or results", ErrMalformed)
	}
	at := time.Unix(*c.Time, 0).UTC()
	if at.After(now.Add(10*time.Minute)) || at.Year() < 2020 {
		return nil, fmt.Errorf("%w: conformance time out of range", ErrMalformed)
	}
	sum := sha256.Sum256(data)
	run := baseRun("conformance", targetClass, "vps-conformance", sum[:], at, now)
	run.Component = snapshot.Component{Name: "machine"}
	run.Withheld = DetailWithheld + " The host's marker files are not published."
	dropped := 0
	for _, r := range c.Results {
		id := r.Timer
		title := ""
		switch {
		case id == "host layer":
			title = "The server's settings match the Machine release it is meant to run"
		case id == "access guard":
			title = "The last change to the server's settings kept administrators' access working"
		case timerRe.MatchString(id):
			title = "Timer " + strings.TrimSuffix(id, ".timer") + " is installed, enabled and on schedule"
			if t, ok := JobTitles[strings.TrimSuffix(id, ".timer")]; ok {
				title = t + ": this job is installed, switched on and on schedule"
			}
		default:
			dropped++
			continue
		}
		var cat string
		switch r.Status {
		case "ok":
			cat = snapshot.Pass
		case "fail":
			cat = snapshot.Fail
		default:
			cat = snapshot.Error
		}
		run.Counts.Add(cat)
		run.Results = append(run.Results, snapshot.Result{ID: id, Title: title, Result: cat, Detail: detail(r.Detail)})
	}
	if dropped > 0 {
		run.Withheld += fmt.Sprintf(" %d checks with unrecognised names were left out.", dropped)
	}
	if len(run.Results) == 0 {
		return nil, fmt.Errorf("%w: no conformance results", ErrMalformed)
	}
	// The file's own failure count must agree with what was read.
	if run.Counts.Fail+run.Counts.Error < *c.Failed-dropped {
		return nil, fmt.Errorf("%w: conformance counts do not match its results", ErrMalformed)
	}
	return run, nil
}

// LiveStateChecks is the allowlist of live-state check names
// (scripts/cis/live-state.sh and make cis-scan's login checks), each with
// the title published for it.
var LiveStateChecks = map[string]string{
	"audit":            "The loaded audit rules match the rules on disk, and are locked",
	"audit-merge":      "The audit rules on disk match their sources",
	"sysctl":           "Every kernel setting on disk is the running value",
	"sshd":             "The running SSH server enforces the scaffold's policy",
	"pam":              "The sign-in stack locks out repeated failures",
	"pam-stack":        "The sign-in stack locks out repeated failures",
	"pam-cron":         "Scheduled jobs run with no credential failures",
	"pam-probe":        "A test account is locked after repeated wrong passwords",
	"pam-session":      "A console session opens and closes",
	"apparmor":         "Every AppArmor profile is enforced",
	"motd":             "The sign-in banner names no operating system",
	"firewall":         "The firewall denies by default and accepts no discovery traffic",
	"ssh-admin":        "The administrator account signs in with its key",
	"ssh-deploy":       "The deploy account can run only the deploy wrapper",
	"ssh-password":     "SSH refuses password sign-in",
	"ssh-root":         "SSH refuses root sign-in",
	"container-host":   "Containers cannot reach the host itself",
	"container-egress": "Containers reach only the allowlisted outside services",
}

var liveLineRe = regexp.MustCompile(`^(PASS|FAIL) ([a-z0-9-]{1,40}): (.*)$`)

// ParseLiveState reads live-state.sh output ("PASS name: detail" lines). The
// detail is stored with the run, as ParseConformance's is. The file has no time of its own, so its
// modification time is the run's completion time.
func ParseLiveState(path, targetClass string, now time.Time) (*snapshot.Run, error) {
	data, err := bounded.ReadFile(path, MaxLiveStateBytes)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	at := st.ModTime().UTC().Truncate(time.Second)
	sum := sha256.Sum256(data)
	run := baseRun("live-state", targetClass, "live-state", sum[:], at, now)
	run.Component = snapshot.Component{Name: "machine"}
	run.Started = nil
	run.Withheld = DetailWithheld + " The completion time is when the results were written."
	seen := map[string]bool{}
	dropped, other := 0, 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		m := liveLineRe.FindStringSubmatch(line)
		if m == nil {
			if strings.TrimSpace(line) != "" {
				other++
			}
			continue
		}
		title, ok := LiveStateChecks[m[2]]
		if !ok {
			dropped++
			continue
		}
		cat := snapshot.Pass
		if m[1] == "FAIL" {
			cat = snapshot.Fail
		}
		if seen[m[2]] {
			// A repeated check counts once, and a failure wins.
			if cat == snapshot.Fail {
				for i := range run.Results {
					if run.Results[i].ID == m[2] && run.Results[i].Result == snapshot.Pass {
						run.Results[i].Result, run.Results[i].Detail = snapshot.Fail, detail(m[3])
						run.Counts.Pass--
						run.Counts.Fail++
					}
				}
			}
			continue
		}
		seen[m[2]] = true
		run.Counts.Add(cat)
		run.Results = append(run.Results, snapshot.Result{ID: m[2], Title: title, Result: cat, Detail: detail(m[3])})
		if len(run.Results) > MaxChecks {
			return nil, fmt.Errorf("%w: too many checks", ErrMalformed)
		}
	}
	if len(run.Results) == 0 {
		return nil, fmt.Errorf("%w: no PASS or FAIL lines", ErrMalformed)
	}
	if other > 0 {
		run.Withheld += fmt.Sprintf(" %d lines that were not results were left out.", other)
	}
	if dropped > 0 {
		run.Withheld += fmt.Sprintf(" %d checks with unrecognised names were left out.", dropped)
	}
	return run, nil
}

func baseRun(suite, targetClass, tool string, sum []byte, completed, now time.Time) *snapshot.Run {
	hexsum := hex.EncodeToString(sum)
	return &snapshot.Run{
		Schema:       snapshot.Schema,
		Kind:         snapshot.KindAssuranceRun,
		RunID:        RunID(suite, completed, hexsum),
		Suite:        suite,
		Tool:         snapshot.Tool{Name: tool},
		TargetClass:  targetClass,
		Started:      nil,
		Completed:    snapshot.S(completed.UTC().Format(time.RFC3339)),
		Collected:    now.UTC().Format(time.RFC3339),
		Outcome:      snapshot.OutcomeCompleted,
		SourceSHA256: hexsum,
	}
}
