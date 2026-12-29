package sources

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// What the weekly host audit keeps of the container check and of ssh-audit.
const (
	ContainerPolicy = "container-policy.json"
	SSHAudit        = "ssh-audit.json"
	hostAuditSchema = "backbar.host-audit/1"
	// GatewaySchema is GitHub's checks of one commit of the gateway, written
	// by Machine's scripts/server/gateway-checks.py into the server's
	// repository.
	GatewaySchema = "backbar.gateway-checks/1"
	gatewayHome   = "https://github.com/backbar-dev/interlock/"
)

var (
	policyKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,39}$`)
	algorithmRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._+-]{0,79}$`)
	checkNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ,()/._-]{0,99}$`)
	checkURLRe  = regexp.MustCompile(`^https://github\.com/backbar-dev/interlock/actions/runs/[0-9]{1,20}/job/[0-9]{1,20}$`)
)

// weekly opens one of the two files: when the tool ran, and its report.
func weekly(path, suite, targetClass, tool string, report any, now time.Time) (*snapshot.Run, error) {
	data, err := bounded.ReadFile(path, maxAuditBytes)
	if err != nil {
		return nil, err
	}
	doc := struct {
		Schema string `json:"schema"`
		Start  int64  `json:"start"`
		End    int64  `json:"end"`
		Report any    `json:"report"`
	}{Report: report}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	start, end := time.Unix(doc.Start, 0).UTC(), time.Unix(doc.End, 0).UTC()
	if doc.Schema != hostAuditSchema || start.Year() < 2020 || end.Before(start) || end.After(now.Add(10*time.Minute)) {
		return nil, fmt.Errorf("%w: the audit's schema or times are out of range", ErrMalformed)
	}
	sum := sha256.Sum256(data)
	run := baseRun(suite, targetClass, tool, sum[:], end, now)
	run.Started = snapshot.S(start.Format(time.RFC3339))
	run.Component = snapshot.Component{Name: "machine"}
	return run, nil
}

// worse orders the results of two containers of one service.
var worse = map[string]int{snapshot.Pass: 0, snapshot.NotChecked: 1, snapshot.AcceptedException: 2, snapshot.Error: 3, snapshot.Fail: 4}

// ParseContainerPolicy reads the scaffold's check of each running container.
// service names a container, or gives "" for one that this server does not
// name. Its checks are still listed, without the name.
func ParseContainerPolicy(path, targetClass string, texts *snapshot.CheckCatalogue, service func(container string) string, now time.Time) (*snapshot.Run, error) {
	var report struct {
		Containers map[string]map[string]string `json:"containers"`
	}
	run, err := weekly(path, "container-policy", targetClass, "check-compose-hardening", &report, now)
	if err != nil {
		return nil, err
	}
	containers := make([]string, 0, len(report.Containers))
	for c := range report.Containers {
		containers = append(containers, c)
	}
	sort.Strings(containers)
	at, unnamed := map[string]int{}, 0
	for _, c := range containers {
		name := service(c)
		if name == "" {
			unnamed++
			name = fmt.Sprintf("another container (%d)", unnamed)
		}
		keys := make([]string, 0, len(report.Containers[c]))
		for k := range report.Containers[c] {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !policyKeyRe.MatchString(k) {
				return nil, fmt.Errorf("%w: a check's name is not plain", ErrMalformed)
			}
			row := snapshot.Result{ID: k, Title: "Container check " + k, Service: name, Result: snapshot.Error}
			switch report.Containers[c][k] {
			case "PASS":
				row.Result = snapshot.Pass
			case "WARN":
				row.Result = snapshot.Fail
			case "EXCEPTED":
				row.Result, row.Underlying = snapshot.AcceptedException, snapshot.Fail
				row.Exception = &snapshot.Exception{Register: "audit-exceptions", Title: "Accepted for this container in the server's own settings"}
			case "NOT CHECKED":
				row.Result = snapshot.NotChecked
			}
			if describe(texts, &row) {
				continue
			}
			// Two containers of one service are one row, and the worse counts.
			if i, twice := at[name+"/"+k]; twice {
				if worse[row.Result] > worse[run.Results[i].Result] {
					run.Results[i] = row
				}
				continue
			}
			at[name+"/"+k] = len(run.Results)
			run.Results = append(run.Results, row)
		}
	}
	if len(run.Results) == 0 || len(run.Results) > MaxRules {
		return nil, fmt.Errorf("%w: the number of container checks is out of range", ErrMalformed)
	}
	for _, r := range run.Results {
		run.Counts.Add(r.Result)
	}
	if unnamed > 0 {
		run.Withheld = "Containers that this server does not name are listed without their names."
	}
	return run, nil
}

// ParseSSHAudit reads ssh-audit's JSON. Each group of methods is one check: it
// fails when ssh-audit calls one of the methods unsafe or weak. The report's
// fingerprints of the server's keys are not published.
func ParseSSHAudit(path, targetClass string, texts *snapshot.CheckCatalogue, now time.Time) (*snapshot.Run, error) {
	type method struct {
		Algorithm string `json:"algorithm"`
		Notes     struct {
			Fail []string `json:"fail"`
			Warn []string `json:"warn"`
		} `json:"notes"`
	}
	var report struct {
		Kex []method `json:"kex"`
		Key []method `json:"key"`
		Enc []method `json:"enc"`
		Mac []method `json:"mac"`
	}
	run, err := weekly(path, "ssh", targetClass, "ssh-audit", &report, now)
	if err != nil {
		return nil, err
	}
	for _, g := range []struct {
		id   string
		list []method
	}{{"kex", report.Kex}, {"key", report.Key}, {"enc", report.Enc}, {"mac", report.Mac}} {
		if len(g.list) == 0 || len(g.list) > 100 {
			return nil, fmt.Errorf("%w: ssh-audit's report is not complete", ErrMalformed)
		}
		row := snapshot.Result{ID: g.id, Title: "SSH methods: " + g.id, Result: snapshot.Pass}
		var good, bad []string
		for _, m := range g.list {
			if !algorithmRe.MatchString(m.Algorithm) {
				return nil, fmt.Errorf("%w: the name of an SSH method is not plain", ErrMalformed)
			}
			// OpenSSH's own names end in @openssh.com, which has the form of
			// an email address.
			name, _, _ := strings.Cut(m.Algorithm, "@")
			if notes := append(slices.Clone(m.Notes.Fail), m.Notes.Warn...); len(notes) > 0 {
				row.Result = snapshot.Fail
				bad = append(bad, name+" ("+strings.Join(notes, "; ")+")")
			} else {
				good = append(good, name)
			}
		}
		text := ""
		if len(bad) > 0 {
			text = "Weak or unsafe: " + strings.Join(bad, ", ") + ". "
		}
		if len(good) > 0 {
			text += "Safe: " + strings.Join(good, ", ") + "."
		}
		row.Detail = detail(text)
		describe(texts, &row)
		run.Counts.Add(row.Result)
		run.Results = append(run.Results, row)
	}
	run.Withheld = "The fingerprints of the server's own keys were left out."
	return run, nil
}

// ParseGatewayChecks reads GitHub's checks of one commit of the gateway. They
// ran on GitHub, and never on this server.
func ParseGatewayChecks(path string, now time.Time) (*snapshot.Run, error) {
	data, err := bounded.ReadFile(path, maxAuditBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Schema string `json:"schema"`
		Commit string `json:"commit"`
		Checks []struct {
			Name      string `json:"name"`
			Result    string `json:"result"`
			Started   string `json:"started"`
			Completed string `json:"completed"`
			URL       string `json:"url"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if doc.Schema != GatewaySchema || !shaRe.MatchString(doc.Commit) || len(doc.Checks) == 0 || len(doc.Checks) > MaxChecks {
		return nil, fmt.Errorf("%w: these are not the gateway's checks", ErrMalformed)
	}
	var first, last time.Time
	var rows []snapshot.Result
	seen := map[string]bool{}
	for _, c := range doc.Checks {
		start, err1 := time.Parse(time.RFC3339, c.Started)
		end, err2 := time.Parse(time.RFC3339, c.Completed)
		if err1 != nil || err2 != nil || end.Before(start) || end.After(now.Add(10*time.Minute)) ||
			!checkNameRe.MatchString(c.Name) || !checkURLRe.MatchString(c.URL) || seen[c.Name] {
			return nil, fmt.Errorf("%w: one of the gateway's checks is not valid", ErrMalformed)
		}
		seen[c.Name] = true
		if first.IsZero() || start.Before(first) {
			first = start
		}
		if end.After(last) {
			last = end
		}
		res, ok := map[string]string{"success": snapshot.Pass, "failure": snapshot.Fail, "skipped": snapshot.NotChecked,
			"neutral": snapshot.NotChecked}[c.Result]
		if !ok {
			res = snapshot.Error
		}
		rows = append(rows, snapshot.Result{ID: c.Name, Title: c.Name, Result: res, URL: c.URL})
	}
	sum := sha256.Sum256(data)
	run := baseRun("gateway", "CI build", "GitHub Actions", sum[:], last, now)
	run.Started = snapshot.S(first.UTC().Format(time.RFC3339))
	run.Component = snapshot.Component{Name: "interlock", Commit: &doc.Commit}
	run.TestedOn, run.URL = "GitHub", gatewayHome+"commit/"+doc.Commit
	run.Withheld = "Tested on GitHub, not on this server."
	run.Results = rows
	for _, r := range rows {
		run.Counts.Add(r.Result)
	}
	return run, nil
}
