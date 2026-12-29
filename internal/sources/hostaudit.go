package sources

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// The results that Machine's weekly host audit keeps in its folder.
const (
	LynisReport   = "lynis-report.dat"
	DockerBench   = "docker-bench.json"
	maxAuditBytes = 2 << 20
	maxAuditTests = 1000
)

var (
	lynisTestRe = regexp.MustCompile(`^[A-Z]{2,6}-[0-9]{4}$`)
	benchIDRe   = regexp.MustCompile(`^[0-9]{1,2}(?:\.[0-9]{1,2}){1,3}$`)
	benchDescRe = regexp.MustCompile(`^(?:[0-9.]+ )?(.+?)(?: \((?:Automated|Manual|Scored|Not Scored)\))?$`)
)

// ParseLynis reads Lynis's report. A test that gave a warning failed. A test
// that only suggested something passed, and its detail has the suggestion.
func ParseLynis(path, targetClass string, now time.Time) (*snapshot.Run, error) {
	data, err := bounded.ReadFile(path, maxAuditBytes)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	var version, index, executed, skipped, began string
	finished := false
	var order []string
	warned, words := map[string]bool{}, map[string][]string{}
	finding := func(value, kind string) {
		// The test, the finding, and at times what it concerns and a remedy.
		f := strings.Split(value, "|")
		if len(f) < 2 || !lynisTestRe.MatchString(f[0]) {
			return
		}
		text := kind + strings.TrimSuffix(strings.TrimSpace(f[1]), ".") + "."
		for _, more := range f[2:] {
			if more = strings.TrimPrefix(strings.TrimSpace(more), "text:"); more != "" && more != "-" {
				text += " " + strings.TrimSuffix(more, ".") + "."
			}
		}
		if words[f[0]] == nil {
			order = append(order, f[0])
		}
		words[f[0]] = append(words[f[0]], text)
		warned[f[0]] = warned[f[0]] || kind == "Warning: "
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, _ := strings.Cut(line, "=")
		switch key {
		case "lynis_version":
			version = value
		case "report_datetime_start":
			began = value
		case "finish":
			finished = value == "true"
		case "hardening_index":
			index = value
		case "tests_executed":
			executed = value
		case "tests_skipped":
			skipped = value
		case "warning[]":
			finding(value, "Warning: ")
		case "suggestion[]":
			finding(value, "Suggestion: ")
		}
	}
	n, err := strconv.Atoi(index)
	if err != nil || n < 0 || n > 100 || executed == "" || !finished {
		return nil, fmt.Errorf("%w: the Lynis report is not complete", ErrMalformed)
	}
	at := st.ModTime().UTC().Truncate(time.Second)
	if at.After(now.Add(10 * time.Minute)) {
		return nil, fmt.Errorf("%w: the Lynis report is from the future", ErrMalformed)
	}
	sum := sha256.Sum256(data)
	run := baseRun("lynis", targetClass, "Lynis", sum[:], at, now)
	if versionRe.MatchString(version) {
		run.Tool.Version = &version
	}
	// Lynis writes the server's own time, without its zone.
	if start, err := time.ParseInLocation("2006-01-02 15:04:05", began, time.Local); err == nil && !start.After(at) && at.Sub(start) < 6*time.Hour {
		run.Started = snapshot.S(start.UTC().Format(time.RFC3339))
	}
	run.Component = snapshot.Component{Name: "machine"}
	run.Withheld = DetailWithheld + " A test that only gave a suggestion counts as passed. The completion time is when the report was written."
	run.Score = &snapshot.Score{Numerator: n, Denominator: 100, Excluded: "This is Lynis's own hardening index, not a share of the tests."}
	seen := map[string]bool{}
	add := func(id, result string) {
		if seen[id] || !lynisTestRe.MatchString(id) {
			return
		}
		seen[id] = true
		run.Counts.Add(result)
		run.Results = append(run.Results, snapshot.Result{ID: id, Title: "Lynis test " + id, Result: result,
			Detail: detail(strings.Join(words[id], " "))})
	}
	for _, id := range order {
		if warned[id] {
			add(id, snapshot.Fail)
		}
	}
	for _, id := range strings.Split(executed, "|") {
		add(id, snapshot.Pass)
	}
	// Skipped, so it did not pass, even where Lynis left a suggestion.
	for _, id := range strings.Split(skipped, "|") {
		add(id, snapshot.NotApplicable)
	}
	// The rest gave a suggestion without being in either list.
	for _, id := range order {
		add(id, snapshot.Pass)
	}
	if len(run.Results) == 0 || len(run.Results) > maxAuditTests {
		return nil, fmt.Errorf("%w: the number of Lynis tests is out of range", ErrMalformed)
	}
	return run, nil
}

// ParseDockerBench reads the JSON of docker-bench-security. INFO and NOTE say
// that a person has to judge the matter, so those checks are not checked.
func ParseDockerBench(path, targetClass string, texts *snapshot.CheckCatalogue, now time.Time) (*snapshot.Run, error) {
	data, err := bounded.ReadFile(path, maxAuditBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version string `json:"dockerbenchsecurity"`
		Start   int64  `json:"start"`
		End     int64  `json:"end"`
		Tests   []struct {
			Results []struct {
				ID      string `json:"id"`
				Desc    string `json:"desc"`
				Result  string `json:"result"`
				Details string `json:"details"`
			} `json:"results"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	start, end := time.Unix(doc.Start, 0).UTC(), time.Unix(doc.End, 0).UTC()
	if start.Year() < 2020 || end.Before(start) || end.After(now.Add(10*time.Minute)) {
		return nil, fmt.Errorf("%w: the Docker benchmark's times are out of range", ErrMalformed)
	}
	sum := sha256.Sum256(data)
	run := baseRun("docker-host", targetClass, "docker-bench-security", sum[:], end, now)
	if versionRe.MatchString(doc.Version) {
		run.Tool.Version = &doc.Version
	}
	run.Started = snapshot.S(start.Format(time.RFC3339))
	run.Component = snapshot.Component{Name: "machine"}
	run.Withheld = DetailWithheld + " A check that a person has to judge is shown as not checked."
	seen := map[string]bool{}
	for _, group := range doc.Tests {
		for _, r := range group.Results {
			if !benchIDRe.MatchString(r.ID) || seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			cat, ok := map[string]string{"PASS": snapshot.Pass, "WARN": snapshot.Fail,
				"INFO": snapshot.NotChecked, "NOTE": snapshot.NotChecked}[r.Result]
			if !ok {
				cat = snapshot.Error
			}
			title := r.ID
			if m := benchDescRe.FindStringSubmatch(strings.Join(strings.Fields(r.Desc), " ")); m != nil {
				title = bounded200(m[1])
			}
			row := snapshot.Result{ID: r.ID, Title: title, Result: cat, Detail: detail(r.Details)}
			describe(texts, &row)
			if r.ID == "1.1.2" {
				row.Detail = nil // it names accounts
			}
			run.Counts.Add(cat)
			run.Results = append(run.Results, row)
		}
	}
	if len(run.Results) == 0 || len(run.Results) > maxAuditTests {
		return nil, fmt.Errorf("%w: the number of Docker checks is out of range", ErrMalformed)
	}
	return run, nil
}

func bounded200(s string) string {
	if r := []rune(s); len(r) > MaxTitleLength {
		return string(r[:MaxTitleLength])
	}
	return s
}
