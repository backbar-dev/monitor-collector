package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

var fixedNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func td(parts ...string) string {
	p, _ := filepath.Abs(filepath.Join(append([]string{"..", "..", "testdata"}, parts...)...))
	return p
}

// fixtureConfig points the collector at the fixture tree, with a fresh
// output and state folder.
func fixtureConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	ev := func(p ...string) string { return td(append([]string{"evidence"}, p...)...) }
	return &config.Config{
		Schema: config.Schema, OutDir: filepath.Join(dir, "public"), StateDir: filepath.Join(dir, "state"),
		TargetClass: "live demo host", SampleInterval: 30, KeepSnapshots: 3, ComposeProject: "deploy",
		Apps: []config.App{
			{Name: "monitor", Title: "Monitor", Services: []string{"monitor"}},
			{Name: "website", Title: "Website", Services: []string{"caddy", "website-builder"}},
			{Name: "gateway", Title: "Sign-in gateway", Services: []string{"gateway"}},
			{Name: "bookings", Title: "Bookings", Services: []string{"bookings"}},
		},
		Disks:           []config.Disk{{Label: "data volume", Path: dir}},
		Backups:         []config.Backup{{Service: "monitor", LimitHours: 26}, {Service: "website", LimitHours: 26}, {Service: "bookings", LimitHours: 26}},
		GenericAccounts: []string{"deploy", "admin"},
		Sources: config.Sources{
			ProcRoot: td("host", "proc"), CgroupRoot: td("host", "cgroup"), DockerRoot: td("host", "docker"),
			Conformance: ev("conformance", "last.json"),
			XCCDF: []config.XCCDF{{Suite: "cis-host", Dir: ev("cis-scan"), TargetClass: "fresh test VM",
				Expected: ev("cis-scan", "expected-results.tsv"), Tailoring: ev("cis-scan", "tailoring.xml"),
				RuleMap: ev("cis-scan", "rule-map.tsv"), ExceptionGroups: ev("cis-scan", "exception-groups.tsv"), Arch: "aarch64"}},
			LiveState: ev("live-state.txt"), LiveStateTargetClass: "fresh test VM",
			DeployHistory: ev("deploy", "history"), DeployJournal: ev("deploy", "journal.json"),
			SiteApplied: ev("site-applied"), BackupStamps: ev("backup", "success"),
		},
	}
}

func run(t *testing.T, cfg *config.Config, now time.Time) string {
	t.Helper()
	out, err := Run(cfg, Options{Now: func() time.Time { return now }, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return out
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// Every value that appears in the fixtures and must never be published.
var forbidden = []string{
	"vm-fixture-7", "example.invalid", "192.0.2.", "198.51.100.", "2001:db8", "02:00:5E",
	"fixtureuser", "fixture-not-a-real-secret", "SECRET_KEY", "DATABASE_URL",
	"/srv", "/var/lib", "/var/cache", "/opt/", "/etc/systemd", "evil", "unlisted-tool", "Permission denied",
	"1111111111", "2222222222", "3333333333", "deploy-releases", "drill-box", "last fired",
	"curl", "applied abc1234",
}

func TestSnapshotFromFixtures(t *testing.T) {
	cfg := fixtureConfig(t)
	out := run(t, cfg, fixedNow)

	// current points at the snapshot just written.
	link, err := os.Readlink(filepath.Join(cfg.OutDir, "current"))
	if err != nil || filepath.Join(cfg.OutDir, link) != out {
		t.Fatalf("current = %q, %v; want %s", link, err, out)
	}

	// The manifest lists every file with its hash and size, and nothing else.
	var man snapshot.Manifest
	readJSON(t, filepath.Join(out, "manifest.json"), &man)
	if man.Schema != snapshot.ManifestSchema || len(man.Files) < 6 {
		t.Fatalf("manifest: %+v", man)
	}
	listed := map[string]bool{"manifest.json": true}
	for _, f := range man.Files {
		data, err := os.ReadFile(filepath.Join(out, f.Path))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(data)) != f.Size {
			t.Errorf("%s does not match its manifest entry", f.Path)
		}
		listed[f.Path] = true
	}
	filepath.Walk(out, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(out, p)
			if !listed[rel] {
				t.Errorf("%s is not in the manifest", rel)
			}
			if info.Mode().Perm() != 0o644 {
				t.Errorf("%s has mode %v", rel, info.Mode().Perm())
			}
		}
		return nil
	})

	// Nothing from the forbidden list appears anywhere.
	filepath.Walk(out, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(p)
		for _, f := range forbidden {
			if strings.Contains(string(data), f) {
				t.Errorf("%s contains %q", p, f)
			}
		}
		var v map[string]any
		if json.Unmarshal(data, &v) != nil {
			t.Errorf("%s is not JSON", p)
		}
		if v["schema"] != snapshot.Schema && v["schema"] != snapshot.ManifestSchema {
			t.Errorf("%s has schema %v", p, v["schema"])
		}
		if _, ok := v["kind"].(string); !ok {
			t.Errorf("%s has no kind", p)
		}
		return nil
	})

	var sum snapshot.Summary
	readJSON(t, filepath.Join(out, "summary.json"), &sum)
	if sum.Kind != snapshot.KindLive || *sum.MemoryTotalMiB.Value != 1967.1 || *sum.MemoryAvailableMiB.Value != 884 {
		t.Errorf("memory: %+v %+v", sum.MemoryTotalMiB, sum.MemoryAvailableMiB)
	}
	if *sum.SwapUsedMiB.Value != 255.996 && *sum.SwapUsedMiB.Value != 256 {
		t.Errorf("swap used = %v", *sum.SwapUsedMiB.Value)
	}
	if *sum.CPUCores.Value != 2 || *sum.Load1PerCore.Value != 0.21 {
		t.Errorf("cpu cores %v, load per core %v", *sum.CPUCores.Value, *sum.Load1PerCore.Value)
	}
	// The same counters twice give no change, so the share cannot be measured.
	if sum.CPUBusyShare.Status != snapshot.Unavailable || sum.CPUBusyShare.Value != nil || !strings.Contains(sum.CPUBusyShare.Reason, "did not advance") {
		t.Errorf("cpu share from identical counters: %+v", sum.CPUBusyShare)
	}
	if sum.RequestRate.Status != snapshot.NotMeasured || sum.RequestRate.Value != nil {
		t.Errorf("request rate must read not measured: %+v", sum.RequestRate)
	}
	if *sum.ContainersRunning.Value != 4 || *sum.AppsRunning.Value != 2 {
		t.Errorf("containers %v, apps %v", *sum.ContainersRunning.Value, *sum.AppsRunning.Value)
	}
	if sum.BackupsStatus != snapshot.NotPublished || len(sum.Backups) != 0 {
		t.Errorf("backup age is published without the operator's choice")
	}
	if sum.Collector.Cost != nil {
		t.Errorf("the first run has no previous cost to publish")
	}

	var svc snapshot.Services
	readJSON(t, filepath.Join(out, "services.json"), &svc)
	byName := map[string]snapshot.App{}
	for _, a := range svc.Apps {
		byName[a.Name] = a
	}
	if a := byName["monitor"]; a.Status != "running" || *a.MemoryMiB.Value != 40 {
		t.Errorf("monitor: %+v", a)
	}
	if a := byName["website"]; a.ContainersRunning != 2 || *a.MemoryMiB.Value != 90 || *a.Restarts.Value != 2 || *a.OOMKills.Value != 1 {
		t.Errorf("website: %+v mem %v", a, *a.MemoryMiB.Value)
	}
	if a := byName["gateway"]; a.Status != "not running" || a.MemoryMiB.Value != nil || *a.Restarts.Value != 5 {
		t.Errorf("gateway: %+v", a)
	}
	if a := byName["bookings"]; a.Status != "not found" || a.MemoryMiB.Value != nil || a.Restarts.Value != nil {
		t.Errorf("bookings: %+v", a)
	}
	if svc.Other.ContainersRunning != 1 || *svc.Other.MemoryMiB.Value != 20 {
		t.Errorf("other: %+v", svc.Other)
	}

	var idx snapshot.Index
	readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
	suites := map[string]snapshot.SuiteEntry{}
	for _, s := range idx.Suites {
		suites[s.Suite] = s
	}
	for _, id := range []string{"docker-host", "container-policy", "gateway"} {
		if s := suites[id]; s.Status != "not yet checked" || s.LastSuccess != nil || len(s.Runs) != 0 {
			t.Errorf("%s should read not yet checked: %+v", id, s)
		}
	}
	for _, id := range []string{"cis-host", "live-state", "conformance"} {
		s := suites[id]
		if s.Status != "collected" || s.LastSuccess == nil || s.LastAttempt == nil || s.LastAttempt.Outcome != "collected" {
			t.Errorf("%s: %+v", id, s)
		}
	}

	var cis snapshot.Run
	readJSON(t, filepath.Join(out, suites["cis-host"].LastSuccess.Path), &cis)
	if cis.TargetClass != "fresh test VM" || cis.Kind != snapshot.KindAssuranceRun || cis.Tool.Version == nil || *cis.Tool.Version != "1.3.9" {
		t.Errorf("cis run identity: %+v", cis)
	}
	if *cis.Started != "2026-12-06T10:30:29Z" || *cis.Completed != "2026-12-06T10:31:05Z" {
		t.Errorf("times not in UTC: %v %v", *cis.Started, *cis.Completed)
	}
	c := cis.Counts
	if c.Pass != 12 || c.Fail != 4 || c.NotApplicable != 12 || c.AcceptedException == 0 || c.Error != 0 {
		t.Errorf("cis counts: %+v", c)
	}
	if cis.Score.Numerator != 12 || cis.Score.Denominator != 16 {
		t.Errorf("score: %+v", cis.Score)
	}
	if cis.Benchmark == nil || cis.Benchmark.Content == nil || *cis.Benchmark.Content != "ssg 0.1.83" {
		t.Errorf("benchmark: %+v", cis.Benchmark)
	}
	for _, r := range cis.Results {
		if r.Result == snapshot.AcceptedException {
			if r.Underlying == "" || r.Exception == nil || r.Exception.Section == "" || r.Exception.Title == "" {
				t.Errorf("exception without its underlying result or register entry: %+v", r)
			}
		}
		if r.Title == "" {
			t.Errorf("%s has no title", r.ID)
		}
	}

	var live snapshot.Run
	readJSON(t, filepath.Join(out, suites["live-state"].LastSuccess.Path), &live)
	if live.Counts.Fail != 1 || live.Counts.Pass < 10 {
		t.Errorf("live-state counts: %+v", live.Counts)
	}
	for _, r := range live.Results {
		if r.ID == "something-new" {
			t.Errorf("a check not on the allowlist was published")
		}
	}

	var conf snapshot.Run
	readJSON(t, filepath.Join(out, suites["conformance"].LastSuccess.Path), &conf)
	if conf.Counts.Pass != 3 || conf.Counts.Fail != 1 || len(conf.Results) != 4 {
		t.Errorf("conformance: %+v", conf.Counts)
	}

	var deps snapshot.Deployments
	readJSON(t, filepath.Join(out, "deployments.json"), &deps)
	if len(deps.Deployments) != 3 || deps.ReleaseIDs != "withheld" {
		t.Fatalf("deployments: %+v", deps)
	}
	want := []string{"live, probes passed", "rolled back", "live, probes passed"}
	for i, d := range deps.Deployments {
		if d.Outcome != want[i] || d.Release != nil || d.Interruption.Status != snapshot.NotMeasured {
			t.Errorf("deployment %d: %+v", i, d)
		}
	}
	if *deps.Deployments[0].SitesAnswered != 5 {
		t.Errorf("sites answered: %v", *deps.Deployments[0].SitesAnswered)
	}
}

func TestSecondRunMeasuresCPUAndCost(t *testing.T) {
	cfg := fixtureConfig(t)
	run(t, cfg, fixedNow)
	// Advance the CPU counters as if 30 seconds passed with 25% busy.
	proc := t.TempDir()
	for _, f := range []string{"meminfo", "loadavg"} {
		data, _ := os.ReadFile(filepath.Join(cfg.Sources.ProcRoot, f))
		os.WriteFile(filepath.Join(proc, f), data, 0o644)
	}
	os.WriteFile(filepath.Join(proc, "stat"), []byte(
		"cpu  3755 34 2290 22630063 6290 127 456 0 0 0\ncpu0 1 0 0 0 0 0 0 0 0 0\ncpu1 1 0 0 0 0 0 0 0 0 0\n"), 0o644)
	cfg.Sources.ProcRoot = proc
	cfg.Publish.BackupAge = true
	out := run(t, cfg, fixedNow.Add(30*time.Second))
	var sum snapshot.Summary
	readJSON(t, filepath.Join(out, "summary.json"), &sum)
	if sum.CPUBusyShare.Status != snapshot.Measured || *sum.CPUBusyShare.Value != 0.25 {
		t.Errorf("cpu share: %+v", sum.CPUBusyShare)
	}
	if sum.Collector.Cost == nil || sum.Collector.Cost.MaxRSSMiB <= 0 {
		t.Errorf("the second run must publish the first run's cost: %+v", sum.Collector.Cost)
	}
	if sum.BackupsStatus != snapshot.Measured || len(sum.Backups) != 3 {
		t.Fatalf("backups: %v %+v", sum.BackupsStatus, sum.Backups)
	}
	if b := sum.Backups[0]; *b.AgeHours.Value != 6 || !*b.Fresh {
		t.Errorf("monitor backup: %+v", b)
	}
	if b := sum.Backups[1]; *b.AgeHours.Value != 41 || *b.Fresh {
		t.Errorf("website backup: %+v", b)
	}
	if b := sum.Backups[2]; b.AgeHours.Value != nil || *b.Fresh {
		t.Errorf("a backup never recorded must not read fresh: %+v", b)
	}
	var hist snapshot.History
	readJSON(t, filepath.Join(out, "history.json"), &hist)
	if len(hist.Windows) != 3 || len(hist.Windows[0].Series["memory_available_mib"].Points) != 2 {
		t.Errorf("history: %+v", hist.Windows[0].Series["memory_available_mib"])
	}
	// The previous snapshot is still on disk, and the same runs keep their IDs.
	snaps, _ := os.ReadDir(filepath.Join(cfg.OutDir, "snapshots"))
	if len(snaps) != 2 {
		t.Errorf("want two snapshots, have %d", len(snaps))
	}
}

func TestRefusedInputKeepsLastSuccess(t *testing.T) {
	cfg := fixtureConfig(t)
	first := run(t, cfg, fixedNow)
	var idx1 snapshot.Index
	readJSON(t, filepath.Join(first, "assurance", "index.json"), &idx1)

	// Replace the scan with a truncated file and the conformance result with
	// one over its size limit.
	bad := t.TempDir()
	full, _ := os.ReadFile(filepath.Join(cfg.Sources.XCCDF[0].Dir, "results.xml"))
	os.WriteFile(filepath.Join(bad, "results.xml"), full[:len(full)/2], 0o644)
	cfg.Sources.XCCDF[0].Dir = bad
	big := filepath.Join(bad, "last.json")
	os.WriteFile(big, []byte(`{"pad":"`+strings.Repeat("x", 1<<20)+`"}`), 0o644)
	cfg.Sources.Conformance = big
	// And a live-state file with no results at all.
	empty := filepath.Join(bad, "live-state.txt")
	os.WriteFile(empty, []byte("garbage\n"), 0o644)
	cfg.Sources.LiveState = empty

	out := run(t, cfg, fixedNow.Add(time.Hour))
	var idx snapshot.Index
	readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
	for i, s := range idx.Suites {
		if s.Suite != "cis-host" && s.Suite != "conformance" && s.Suite != "live-state" {
			continue
		}
		if s.LastAttempt == nil || s.LastAttempt.Outcome != snapshot.OutcomeRefused || s.LastAttempt.Reason == "" {
			t.Errorf("%s: last attempt should be refused: %+v", s.Suite, s.LastAttempt)
		}
		if s.LastSuccess == nil || s.LastSuccess.RunID != idx1.Suites[i].LastSuccess.RunID {
			t.Errorf("%s: the last success must stay the earlier run", s.Suite)
		}
	}
	data, _ := os.ReadFile(filepath.Join(out, "assurance", "index.json"))
	if strings.Contains(string(data), bad) || strings.Contains(string(data), "/") && strings.Contains(string(data), "tmp") {
		t.Errorf("a refusal reason leaks a path")
	}
}

func TestMissingSourcesReadUnavailable(t *testing.T) {
	cfg := fixtureConfig(t)
	missing := filepath.Join(t.TempDir(), "absent")
	cfg.Sources.ProcRoot = missing
	cfg.Sources.DockerRoot = missing
	cfg.Sources.XCCDF[0].Dir = missing
	cfg.Sources.DeployHistory = ""
	cfg.Disks[0].Path = missing
	out := run(t, cfg, fixedNow)
	var sum snapshot.Summary
	readJSON(t, filepath.Join(out, "summary.json"), &sum)
	for name, m := range map[string]snapshot.Metric{"memory": sum.MemoryAvailableMiB, "cpu": sum.CPUBusyShare,
		"load": sum.Load1, "containers": sum.ContainersRunning, "disk": sum.Disks[0].UsedShare} {
		if m.Status != snapshot.Unavailable || m.Value != nil || m.Reason == "" {
			t.Errorf("%s: %+v", name, m)
		}
	}
	var idx snapshot.Index
	readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
	if s := idx.Suites[0]; s.Status != "not yet checked" || s.LastAttempt.Outcome != "no results on the host" {
		t.Errorf("cis-host with no results: %+v", s)
	}
	var deps snapshot.Deployments
	readJSON(t, filepath.Join(out, "deployments.json"), &deps)
	if deps.Status != snapshot.NotMeasured || len(deps.Deployments) != 0 {
		t.Errorf("deployments without a history: %+v", deps)
	}
}

func TestReleaseIDsOnlyWhenChosen(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Publish.ReleaseIDs = true
	out := run(t, cfg, fixedNow)
	var deps snapshot.Deployments
	readJSON(t, filepath.Join(out, "deployments.json"), &deps)
	if deps.ReleaseIDs != "published" || deps.Deployments[0].Release == nil || *deps.Deployments[0].Release != "333333333333" {
		t.Errorf("release ids: %+v", deps.Deployments[0])
	}
}

func TestSnapshotsArePruned(t *testing.T) {
	cfg := fixtureConfig(t)
	for i := 0; i < 6; i++ {
		run(t, cfg, fixedNow.Add(time.Duration(i)*time.Minute))
	}
	snaps, _ := os.ReadDir(filepath.Join(cfg.OutDir, "snapshots"))
	if len(snaps) != cfg.KeepSnapshots {
		t.Errorf("want %d snapshots, have %d", cfg.KeepSnapshots, len(snaps))
	}
	// Runs whose source did not change keep one immutable ID.
	var idx snapshot.Index
	readJSON(t, filepath.Join(cfg.OutDir, "current", "assurance", "index.json"), &idx)
	if len(idx.Suites[0].Runs) != 1 {
		t.Errorf("an unchanged scan was stored as %d runs", len(idx.Suites[0].Runs))
	}
}

func TestConcurrentRunRefused(t *testing.T) {
	cfg := fixtureConfig(t)
	os.MkdirAll(cfg.StateDir, 0o700)
	unlock, err := lock(cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := Run(cfg, Options{Now: func() time.Time { return fixedNow }, Sleep: func(time.Duration) {}}); err == nil {
		t.Errorf("a second run while one holds the lock must be refused")
	}
}
