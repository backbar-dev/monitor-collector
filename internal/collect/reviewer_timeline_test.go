package collect

// Reviewer tests for C16, the operational timeline (timeline.json). Every run
// here is dated on or after fixedNow, so that the base fixtures (deploys on
// 5 and 6 December 2026) are never in the future.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var rvDay = time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)

// rvEventTimeIs accepts an event dated at the run's start (last_attempt) or
// its end (finished), since the design does not say which "at" is.
func rvEventTimeIs(t *testing.T, e map[string]any, attempt time.Time) bool {
	t.Helper()
	at := rvTime(t, e["at"])
	return at.Equal(attempt) || at.Equal(attempt.Add(5*time.Minute))
}

func TestReviewerTimelineFailureSurvivesSuccesses(t *testing.T) {
	cfg := fixtureConfig(t)
	jobs := t.TempDir()
	cfg.Sources.JobResults = jobs
	failedAt := rvDay.Add(2 * time.Hour)
	rvWriteJob(t, jobs, "backup", failedAt, "exit-code", "The job exited with status 1.")
	rvRun(t, cfg, failedAt.Add(10*time.Minute))
	var out string
	var now time.Time
	for d := 1; d <= 40; d++ {
		at := failedAt.AddDate(0, 0, d)
		rvWriteJob(t, jobs, "backup", at, "success", "")
		now = at.Add(10 * time.Minute)
		out = rvRun(t, cfg, now)
	}
	check := func(out string, now time.Time) {
		t.Helper()
		var failed []map[string]any
		for _, e := range rvEvents(t, out, "backup") {
			switch e["outcome"] {
			case "failed":
				failed = append(failed, e)
			case "succeeded":
				if rvTime(t, e["at"]).Before(now.AddDate(0, 0, -31)) {
					t.Errorf("a success older than 30 days is kept: %v", e)
				}
			}
		}
		if len(failed) != 1 || !rvEventTimeIs(t, failed[0], failedAt) {
			t.Fatalf("the old failure is gone or duplicated: %v", failed)
		}
		f := failed[0]
		if n, _ := rvNum(f["count"]); n != 1 {
			t.Errorf("a failure is merged: count %v", f["count"])
		}
		if strings.TrimSpace(rvStr(f["reason"])) == "" {
			t.Errorf("a failure without a reason: %v", f)
		}
		ev := rvObj(f["evidence"])
		if ev["kind"] != "job record" {
			t.Errorf("failure evidence: %v", ev)
		}
	}
	check(out, now)
	succeeded := 0
	for _, e := range rvEvents(t, out, "backup") {
		if e["outcome"] == "succeeded" {
			succeeded++
		}
	}
	if succeeded < 25 {
		t.Errorf("only %d daily successes are listed for the last 30 days", succeeded)
	}
	// A year later the failure is still listed; the rolled-back deploy from
	// the fixtures (5 December 2026) is too, and the successes are gone.
	later := failedAt.AddDate(0, 0, 380)
	out = rvRun(t, cfg, later)
	check(out, later)
	rolledBack := 0
	for _, e := range rvEvents(t, out, "deploy") {
		if e["outcome"] == "rolled back" {
			rolledBack++
		}
		if e["outcome"] == "succeeded" {
			t.Errorf("a successful deploy from a year ago is kept: %v", e)
		}
	}
	if rolledBack != 1 {
		t.Errorf("the rolled-back deploy is listed %d times a year later", rolledBack)
	}
}

func TestReviewerTimelineMergesSuccessesNotFailures(t *testing.T) {
	cfg := fixtureConfig(t)
	jobs := t.TempDir()
	cfg.Sources.JobResults = jobs
	day := rvDay.AddDate(0, 0, 1) // 8 December
	type step struct {
		h, m   int
		result string
	}
	steps := []step{{1, 0, "success"}, {3, 0, "success"}, {5, 0, "success"}, {7, 0, "exit-code"}, {8, 0, "timeout"},
		{9, 0, "success"}, {10, 0, "success"}, {23, 40, "success"}, {24, 10, "success"}}
	var out string
	for _, s := range steps {
		at := day.Add(time.Duration(s.h)*time.Hour + time.Duration(s.m)*time.Minute)
		rvWriteJob(t, jobs, "backup", at, s.result, "")
		// Every 30-second sample sees the same record; each run is recorded once.
		for i := 0; i < 4; i++ {
			out = rvRun(t, cfg, at.Add(6*time.Minute+time.Duration(i)*30*time.Second))
		}
	}
	failures := map[string]bool{}
	var succ []map[string]any
	for _, e := range rvEvents(t, out, "backup") {
		switch e["outcome"] {
		case "failed":
			if n, _ := rvNum(e["count"]); n != 1 {
				t.Errorf("a failure has count %v", e["count"])
			}
			if fa := e["first_at"]; fa != nil && rvStr(fa) != rvStr(e["at"]) {
				t.Errorf("a failure spans a period: %v", e)
			}
			failures[rvStr(e["at"])] = true
		case "succeeded":
			succ = append(succ, e)
		}
	}
	if len(failures) != 2 {
		t.Errorf("want two separate failures, have %d", len(failures))
	}
	perDay := map[string]float64{}
	eventsPerDay := map[string]int{}
	for _, e := range succ {
		at := rvTime(t, e["at"])
		first := at
		if e["first_at"] != nil {
			first = rvTime(t, e["first_at"])
		}
		if first.UTC().Format("2006-01-02") != at.UTC().Format("2006-01-02") {
			t.Errorf("successes merged across a UTC day: %v", e)
		}
		for f := range failures {
			ft, _ := time.Parse(time.RFC3339, f)
			if ft.After(first) && ft.Before(at) {
				t.Errorf("successes merged across the failure at %s: %v", f, e)
			}
		}
		n, _ := rvNum(e["count"])
		d := at.UTC().Format("2006-01-02")
		perDay[d] += n
		eventsPerDay[d]++
	}
	if perDay["2026-12-08"] != 6 || perDay["2026-12-09"] != 1 {
		t.Errorf("successes counted per day: %v (want 6 on the 8th and 1 on the 9th)", perDay)
	}
	if eventsPerDay["2026-12-08"] != 2 || eventsPerDay["2026-12-09"] != 1 {
		t.Errorf("success events per day: %v (want 2 and 1)", eventsPerDay)
	}
}

// Nothing from failure_reason, the interventions ledger's by, detail and
// boot_id, an unknown unit or an unknown kind is published.
func TestReviewerTimelinePublishesNoPersonalData(t *testing.T) {
	cfg := fixtureConfig(t)
	jobs := t.TempDir()
	cfg.Sources.JobResults = jobs
	ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
	cfg.Sources.Interventions = ledger
	now := rvDay.Add(12 * time.Hour)
	rvWriteJob(t, jobs, "backup", now.Add(-3*time.Hour), "exit-code", "Harriet Okonkwo stopped it from ward 7B.")
	rvWriteJob(t, jobs, "vps-host-apply", now.Add(-2*time.Hour), "Okonkwo-result", "Called Prudence Yarrow.")
	// A unit not on the allowlist.
	os.WriteFile(filepath.Join(jobs, "secret-payroll-export.service.json"), []byte(
		`{"unit":"secret-payroll-export.service","last_attempt":`+itoa(int(now.Add(-time.Hour).Unix()))+
			`,"finished":0,"result":"exit-code","failure_reason":"Zebedee Quartermain","last_success":null,"next_run":null,"person_needed":true}`), 0o640)
	// An allowlisted file whose record names another unit.
	os.WriteFile(filepath.Join(jobs, rvJobFile("vuln-scan")), []byte(
		`{"unit":"hidden-thing-xyz.service","last_attempt":`+itoa(int(now.Add(-time.Hour).Unix()))+
			`,"finished":0,"result":"exit-code","failure_reason":"Zebedee","last_success":null,"next_run":null,"person_needed":true}`), 0o640)
	boot := "9f2c4e6a8b0d1f3e5a7c9e1b3d5f7a9c"
	lines := []string{
		rvInterventionLine(now.Add(-4*time.Hour), rvKnownInterventionKind, "Harriet Okonkwo",
			"Restored bookings after Prudence Yarrow complained", boot),
		rvInterventionLine(now.Add(-5*time.Hour), "rang-patient-family", "Okonkwo", "Rang Mrs Yarrow", boot),
		`{"time": not json, "by": "Okonkwo"}`,
		rvInterventionLine(now.Add(-6*time.Hour), rvKnownInterventionKind, "Longline Personname",
			strings.Repeat("Okonkwo ", 600), boot),
		"\x00\xff\xfe",
	}
	os.WriteFile(ledger, []byte(strings.Join(lines, "\n")+"\n"), 0o640)

	out := rvRun(t, cfg, now)
	needles := []string{"Okonkwo", "Harriet", "ward 7B", "Prudence", "Yarrow", "Zebedee", "Quartermain",
		"secret-payroll", "hidden-thing", "rang-patient-family", "Longline", boot, boot[:12], boot[:8]}
	rvNoNeedles(t, out, "published", needles)

	iv := rvEvents(t, out, "intervention")
	if len(iv) != 1 {
		t.Fatalf("want exactly the one well-formed intervention, have %v", iv)
	}
	if iv[0]["outcome"] != "recorded" || iv[0]["detail"] != rvKnownInterventionKind || iv[0]["app"] != nil {
		t.Errorf("intervention: %v", iv[0])
	}
	if ev := rvObj(iv[0]["evidence"]); ev["kind"] != "interventions ledger" {
		t.Errorf("intervention evidence: %v", ev)
	}
	// Both allowlisted failures are listed, each with a fixed reason.
	for _, kind := range []string{"backup", "host maintenance"} {
		evs := rvEvents(t, out, kind)
		if len(evs) != 1 || evs[0]["outcome"] != "failed" || strings.TrimSpace(rvStr(evs[0]["reason"])) == "" {
			t.Errorf("%s: %v", kind, evs)
		}
	}
	// The vuln-scan file that names another unit must not be read as
	// hidden-thing-xyz; the needles above hold that. Whether it is refused or
	// read as vuln-scan is left open by the design.
}

// The design says only that these values are never published. Keeping
// them in the private state would put personal data in every backup of the
// collector's folder for no purpose, so the reviewer asks that the state
// holds none of them either.
func TestReviewerTimelineStateKeepsNoPersonalData(t *testing.T) {
	cfg := fixtureConfig(t)
	jobs := t.TempDir()
	cfg.Sources.JobResults = jobs
	ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
	cfg.Sources.Interventions = ledger
	now := rvDay.Add(12 * time.Hour)
	rvWriteJob(t, jobs, "backup", now.Add(-3*time.Hour), "exit-code", "Harriet Okonkwo stopped it.")
	boot := "9f2c4e6a8b0d1f3e5a7c9e1b3d5f7a9c"
	os.WriteFile(ledger, []byte(rvInterventionLine(now.Add(-time.Hour), rvKnownInterventionKind, "Prudence Yarrow",
		"Rang Quartermain", boot)+"\n"), 0o640)
	rvRun(t, cfg, now)
	rvRun(t, cfg, now.Add(30*time.Second))
	rvNoNeedles(t, cfg.StateDir, "state", []string{"Okonkwo", "Harriet", "Prudence", "Yarrow", "Quartermain", boot})
}

func TestReviewerTimelineDropsFutureEvents(t *testing.T) {
	cfg := fixtureConfig(t)
	jobs := t.TempDir()
	cfg.Sources.JobResults = jobs
	ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
	cfg.Sources.Interventions = ledger
	now := rvDay.Add(12 * time.Hour)
	rvWriteJob(t, jobs, "backup", now.Add(time.Hour), "exit-code", "")
	rvWriteJob(t, jobs, "vuln-scan", now.Add(-time.Hour), "success", "")
	os.WriteFile(ledger, []byte(
		rvInterventionLine(now.Add(24*time.Hour), rvKnownInterventionKind, "x", "x", "x")+"\n"+
			rvInterventionLine(now.Add(-time.Hour), rvKnownInterventionKind, "x", "x", "x")+"\n"), 0o640)
	out := rvRun(t, cfg, now)
	if evs := rvEvents(t, out, "backup"); len(evs) != 0 {
		t.Errorf("a job run dated an hour ahead is listed: %v", evs)
	}
	if evs := rvEvents(t, out, "intervention"); len(evs) != 1 {
		t.Errorf("want only the past intervention, have %v", evs)
	}
	if evs := rvEvents(t, out, "vulnerability scan"); len(evs) != 1 || evs[0]["outcome"] != "succeeded" {
		t.Errorf("vulnerability scan: %v", evs)
	}
}

func TestReviewerTimelineSourcesNotRecorded(t *testing.T) {
	t.Run("unset", func(t *testing.T) {
		cfg := fixtureConfig(t)
		out := rvRun(t, cfg, fixedNow)
		for _, name := range []string{"scheduled jobs", "interventions"} {
			s := rvSource(t, out, name)
			if s["status"] != "not recorded" || strings.TrimSpace(rvStr(s["reason"])) == "" {
				t.Errorf("%s without a source: %v", name, s)
			}
		}
		if s := rvSource(t, out, "deploys"); s["status"] != "collected" {
			t.Errorf("deploys: %v", s)
		}
		if evs := rvEvents(t, out, "intervention"); len(evs) != 0 {
			t.Errorf("interventions without a ledger: %v", evs)
		}
	})
	t.Run("set but absent", func(t *testing.T) {
		cfg := fixtureConfig(t)
		cfg.Sources.Interventions = filepath.Join(t.TempDir(), "absent.jsonl")
		cfg.Sources.JobResults = filepath.Join(t.TempDir(), "absent")
		out := rvRun(t, cfg, fixedNow)
		if s := rvSource(t, out, "interventions"); s["status"] != "not recorded" || strings.TrimSpace(rvStr(s["reason"])) == "" {
			t.Errorf("an absent ledger: %v", s)
		}
		if s := rvSource(t, out, "scheduled jobs"); s["status"] == "collected" || strings.TrimSpace(rvStr(s["reason"])) == "" {
			t.Errorf("an absent job-results folder: %v", s)
		}
		rvNoNeedles(t, out, "published", []string{"absent"})
	})
	t.Run("deploys unset", func(t *testing.T) {
		cfg := fixtureConfig(t)
		cfg.Sources.DeployHistory = ""
		out := rvRun(t, cfg, fixedNow)
		if s := rvSource(t, out, "deploys"); s["status"] == "collected" || strings.TrimSpace(rvStr(s["reason"])) == "" {
			t.Errorf("deploys without a history: %v", s)
		}
		if evs := rvEvents(t, out, "deploy"); len(evs) != 0 {
			t.Errorf("deploys without a history: %v", evs)
		}
	})
}

func TestReviewerTimelineBoundedInputs(t *testing.T) {
	cfg := fixtureConfig(t)
	jobs := t.TempDir()
	cfg.Sources.JobResults = jobs
	ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
	cfg.Sources.Interventions = ledger
	now := rvDay.Add(12 * time.Hour)
	// A job file over 16 KiB, one that is not JSON, and one that is a link.
	os.WriteFile(filepath.Join(jobs, rvJobFile("backup")), []byte(`{"unit":"backup.service","last_attempt":`+
		itoa(int(now.Add(-time.Hour).Unix()))+`,"result":"exit-code","failure_reason":"`+strings.Repeat("p", 17<<10)+`"}`), 0o640)
	os.WriteFile(filepath.Join(jobs, rvJobFile("vuln-scan")), []byte("\x00\xff not json"), 0o640)
	// A ledger whose only well-formed line is more than 4 MiB before its end
	// (round 2: only the last 4 MiB is read).
	var b strings.Builder
	b.WriteString(rvInterventionLine(now.Add(-time.Hour), rvKnownInterventionKind, "Beyondlimit Person", "x", "x") + "\n")
	for b.Len() < 4<<20+2048 {
		b.WriteString(`{"time":"broken"}` + "\n")
	}
	os.WriteFile(ledger, []byte(b.String()), 0o640)
	out := rvRun(t, cfg, now)
	if evs := rvEvents(t, out, "backup"); len(evs) != 0 {
		t.Errorf("a job file over 16 KiB was read: %v", evs)
	}
	if evs := rvEvents(t, out, "vulnerability scan"); len(evs) != 0 {
		t.Errorf("a job file that is not JSON was read: %v", evs)
	}
	if evs := rvEvents(t, out, "intervention"); len(evs) != 0 {
		t.Errorf("a line before the last 4 MiB of the ledger was read: %v", evs)
	}
	rvNoNeedles(t, out, "published", []string{"Beyondlimit", "ppppppppp"})
}

func TestReviewerTimelineDeploys(t *testing.T) {
	cfg := fixtureConfig(t)
	out := rvRun(t, cfg, fixedNow)
	outcomes := map[string]int{}
	for _, e := range rvEvents(t, out, "deploy") {
		outcomes[rvStr(e["outcome"])]++
		if e["release"] != nil {
			t.Errorf("a deploy names its release while release IDs are withheld: %v", e)
		}
		if ref := rvObj(e["evidence"])["ref"]; ref != nil && strings.Trim(rvStr(ref), "123") == "" {
			t.Errorf("a deploy's evidence ref is its release ID: %v", ref)
		}
	}
	if outcomes["succeeded"] != 2 || outcomes["rolled back"] != 1 || len(outcomes) != 2 {
		t.Errorf("deploy outcomes: %v", outcomes)
	}
	cfg.Publish.ReleaseIDs = true
	out = rvRun(t, cfg, fixedNow.Add(30*time.Second))
	found := false
	for _, e := range rvEvents(t, out, "deploy") {
		if e["release"] == "333333333333" {
			found = true
		}
	}
	if !found {
		t.Errorf("the latest deploy's release is not published when chosen")
	}
}

func TestReviewerTimelineAppUpdated(t *testing.T) {
	r2 := "abcdefabcdef0123456789abcdef0123456789ab"
	for _, publish := range []bool{true, false} {
		name := map[bool]string{true: "published", false: "withheld"}[publish]
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Publish.ReleaseIDs = publish
			root := rvWriteDocker(t, "", rvBaseCtrs())
			cfg.Sources.DockerRoot = root
			out := rvRun(t, cfg, fixedNow)
			if evs := rvEvents(t, out, "app updated"); len(evs) != 0 {
				t.Errorf("the first run has no earlier revision to differ from: %v", evs)
			}
			rvWriteDocker(t, root, rvWithMonitor(func(c *rvCtr) { c.Labels["org.opencontainers.image.revision"] = r2 }))
			rvRun(t, cfg, fixedNow.Add(30*time.Second))
			out = rvRun(t, cfg, fixedNow.Add(60*time.Second))
			evs := rvEvents(t, out, "app updated")
			if len(evs) != 1 || evs[0]["app"] != "monitor" {
				t.Fatalf("want one update of monitor, have %v", evs)
			}
			if publish && evs[0]["release"] != r2[:12] {
				t.Errorf("release = %v", evs[0]["release"])
			}
			if !publish {
				if evs[0]["release"] != nil {
					t.Errorf("release while withheld = %v", evs[0]["release"])
				}
				rvNoNeedles(t, out, "published", []string{r2[:12], rvRevMonitor[:12], r2[:7], rvRevMonitor[:7]})
				rvNoNeedles(t, cfg.OutDir, "every kept snapshot", []string{r2[:12], rvRevMonitor[:12]})
			}
		})
	}
}

// When the operator stops publishing release identifiers, none published
// earlier comes back from the timeline's private history: every later
// snapshot withholds them, including in old "app updated" and deploy events.
func TestReviewerTimelineWithdrawnReleaseIDs(t *testing.T) {
	r2 := "abcdefabcdef0123456789abcdef0123456789ab"
	cfg := fixtureConfig(t)
	cfg.Publish.ReleaseIDs = true
	root := rvWriteDocker(t, "", rvBaseCtrs())
	cfg.Sources.DockerRoot = root
	rvRun(t, cfg, fixedNow)
	rvWriteDocker(t, root, rvWithMonitor(func(c *rvCtr) { c.Labels["org.opencontainers.image.revision"] = r2 }))
	rvRun(t, cfg, fixedNow.Add(30*time.Second))
	cfg.Publish.ReleaseIDs = false
	out := rvRun(t, cfg, fixedNow.Add(60*time.Second))
	rvNoNeedles(t, out, "published after release IDs were withdrawn",
		[]string{r2[:12], rvRevMonitor[:12], "111111111111", "222222222222", "333333333333"})
	for _, e := range rvEvents(t, out, "") {
		if e["release"] != nil || (rvObj(e["evidence"])["ref"] != nil && e["kind"] != "intervention") {
			t.Errorf("an event keeps a release identifier after it was withdrawn: %v", e)
		}
	}
}

// A job that its own condition skipped did not fail.
func TestTimelineRecordsASkipAsNoFailure(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.JobResults = t.TempDir()
	at := rvDay.Add(time.Hour)
	rvWriteJob(t, cfg.Sources.JobResults, "backup", at, "exec-condition", "")
	es := rvEvents(t, rvRun(t, cfg, at.Add(6*time.Minute)), "backup")
	if len(es) != 1 || es[0]["outcome"] != "recorded" || !strings.Contains(rvStr(es[0]["reason"]), "was skipped") {
		t.Errorf("a skipped backup: %v", es)
	}
}
