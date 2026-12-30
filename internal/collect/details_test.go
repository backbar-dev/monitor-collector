package collect

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/details"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
)

const (
	commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func put(t *testing.T, root, path, text string) {
	t.Helper()
	p := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func putRecord(t *testing.T, root, name string, at time.Time, v map[string]any) {
	t.Helper()
	v["schema"], v["time"] = details.RecordSchema, at.Unix()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	put(t, root, "var/lib/backbar-monitor/host-records/"+name, string(data))
}

// hostRoot is a server's own files, with values that must never be
// published beside those that must.
func hostRoot(t *testing.T, now time.Time) string {
	t.Helper()
	root := t.TempDir()
	put(t, root, "usr/lib/os-release", "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")
	put(t, root, "usr/share/distro-info/ubuntu.csv", "version,codename,series,created,release,eol,eol-server,eol-esm\n"+
		"24.04 LTS,Noble Numbat,noble,2023-10-26,2024-04-25,2029-05-31,2029-05-31,2034-04-25\n")
	put(t, root, "var/lib/dpkg/status", `Package: openssh-server
Status: install ok installed
Architecture: amd64
Version: 1:9.6p1-3ubuntu13.8
Description: not published
 Package: not-a-package

Package: docker-ce
Status: hold ok installed
Architecture: amd64
Version: 5:29.1.3-1~ubuntu.24.04~noble

Package: fourpart
Status: install ok installed
Architecture: all
Version: 1.2.3.4

Package: linux-image-6.8.0-99-generic
Status: install ok installed
Architecture: amd64
Version: 6.8.0-99.99

Package: linux-image-6.8.0-101-generic
Status: install ok installed
Architecture: amd64
Version: 6.8.0-101.101

Package: purged
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0
`)
	put(t, root, "var/log/apt/history.log", `
Start-Date: 2026-12-04  06:10:00
Commandline: /usr/bin/unattended-upgrade
Upgrade: openssh-server:amd64 (1:9.6p1-3ubuntu13.7, 1:9.6p1-3ubuntu13.8)
End-Date: 2026-12-04  06:10:20

Start-Date: 2026-12-04  06:11:00
Commandline: /usr/bin/unattended-upgrade
Upgrade: fourpart:all (1.2.3.3, 1.2.3.4)
Remove: linux-image-6.8.0-90-generic:amd64 (6.8.0-90.90)
End-Date: 2026-12-04  06:11:30

Start-Date: 2026-12-05  01:00:00
Commandline: apt install fixture-secret-argument
Requested-By: fixtureuser (1001)
Install: htop:amd64 (3.3.0-4build1), libnl:amd64 (3.7, automatic)
Error: Sub-process /usr/bin/dpkg returned an error code (1)
End-Date: 2026-12-05  01:00:10
`)
	old := filepath.Join(root, "var/log/apt/history.log.1.gz")
	f, err := os.Create(old)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	_, _ = z.Write([]byte("Start-Date: 2026-11-02  03:00:00\nCommandline: /usr/bin/apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install docker-ce\n" +
		"Install: docker-ce:amd64 (5:29.1.3-1~ubuntu.24.04~noble)\nEnd-Date: 2026-11-02  03:00:40\n"))
	if z.Close() != nil || f.Close() != nil {
		t.Fatal("gzip")
	}
	put(t, root, "run/reboot-required", "")
	put(t, root, "run/reboot-required.pkgs", "fourpart\nfourpart\n")
	put(t, root, "etc/passwd", "fixtureuser:x:1001:1001::/home/fixtureuser:/bin/bash\n")
	putRecord(t, root, "packages.json", now.Add(-time.Hour), map[string]any{
		"checked": now.Add(-5 * time.Hour).Unix(),
		"packages": map[string]any{
			"openssh-server:amd64": map[string]any{"version": "1:9.6p1-3ubuntu13.8", "origin": "Ubuntu", "update": "1:9.6p1-3ubuntu13.9", "security": true},
			"docker-ce:amd64":      map[string]any{"version": "5:29.1.3-1~ubuntu.24.04~noble", "origin": "Docker"},
			"fourpart:all":         map[string]any{"version": "1.2.3.3", "origin": "fixtureuser"},
		},
		"policy": map[string]any{"automatic": true, "sources": []string{"Ubuntu security"}, "restart": true, "restart_time": "18:30"}})
	putRecord(t, root, "status.json", now.Add(-time.Minute), map[string]any{
		"timers": []any{
			map[string]any{"timer": "backup.timer", "unit": "backup.service", "last": now.Add(-time.Hour).Unix(), "next": now.Add(time.Hour).Unix()},
			map[string]any{"timer": "fstrim.timer", "unit": "fstrim.service", "last": 0, "next": now.Add(time.Hour).Unix()},
			map[string]any{"timer": "logrotate.timer", "unit": "logrotate.service", "last": now.Add(-time.Hour).Unix(), "next": now.Add(3 * time.Hour).Unix(),
				"started": now.Add(-time.Hour).Unix(), "finished": now.Add(-59 * time.Minute).Unix(), "success": now.Add(-time.Hour).Unix(), "result": "success"},
			map[string]any{"timer": "logrotate-soon.timer", "unit": "logrotate.service", "last": 0, "next": now.Add(2 * time.Hour).Unix()},
			map[string]any{"timer": "xfs_scrub_all.timer", "unit": "xfs_scrub_all.service", "last": now.Add(-time.Hour).Unix(), "next": 0,
				"started": now.Add(-time.Hour).Unix(), "finished": now.Add(-time.Hour).Unix(), "success": 0, "result": "condition"},
		},
		"access": map[string]any{"start": now.Add(-36 * time.Hour).Unix(), "ssh_bans": []int{1, 0, 2, 0, 0, 4}, "ssh_failures": 31},
		"failed": []string{"backup.service", "ssh@7-203.0.113.9:22-198.51.100.7:5555.service", "user@fixtureuser.service"}, "bans": map[string]any{"now": 3, "total": 40}})
	side := func(d, commit string) map[string]any {
		return map[string]any{"digest": "sha256:" + strings.Repeat(d, 64), "version": "v1.2.3", "commit": commit, "source": "https://github.com/backbar-dev/monitor"}
	}
	putRecord(t, root, "images.json", now.Add(-time.Hour), map[string]any{
		"since":   now.Add(-48 * time.Hour).Unix(),
		"machine": map[string]any{"release": "v2026.12.28.2", "deployed": commitB},
		"changes": []any{
			map[string]any{"at": now.Add(-48 * time.Hour).Unix(), "service": "monitor", "image": "ghcr.io/backbar-dev/monitor", "to": side("1", commitA), "evidence": "running containers"},
			map[string]any{"at": now.Add(-24 * time.Hour).Unix(), "service": "monitor", "image": "ghcr.io/backbar-dev/monitor", "from": side("1", commitA), "to": side("2", commitB),
				"release": commitB, "evidence": "release history"},
		}})
	putRecord(t, root, "vulnerabilities.json", now.Add(-time.Hour), map[string]any{
		"version": "0.70.1", "database": now.Add(-5 * time.Hour).Unix(),
		"images": []any{
			map[string]any{"ref": "ghcr.io/backbar-dev/monitor:v1@sha256:" + strings.Repeat("2", 64), "services": []string{"monitor"}, "scanned": true, "findings": []any{
				map[string]any{"id": "CVE-2026-1000", "title": "A fault reported by someone@example.invalid", "package": "stdlib", "installed": "v1.27.1", "fixed": "1.27.5, 1.26.9", "severity": "HIGH", "first_seen": "2026-12-04"},
				map[string]any{"id": "CVE-2026-0999", "title": "A plain fault", "package": "libfour", "installed": "1.2.3.4", "severity": "CRITICAL"},
			}},
			map[string]any{"ref": "redis:8", "services": []string{"cache"}, "scanned": false},
		}})
	put(t, root, "var/lib/backbar-monitor/host-records/live-state.txt", "PASS apparmor: 41 profiles in force\nFAIL sshd: 192.0.2.7 may sign in\nPASS 1, FAIL 1, SKIP 0\n")
	return root
}

func detailConfig(t *testing.T, now time.Time) *config.Config {
	cfg := fixtureConfig(t)
	cfg.Publish.Details = true
	cfg.Sources.HostRoot = hostRoot(t, now)
	cfg.Sources.LiveState = ""
	cfg.Sources.PasswdFile = filepath.Join(cfg.Sources.HostRoot, "etc/passwd")
	return cfg
}

func TestDetailsArePublished(t *testing.T) {
	saved := time.Local
	time.Local = time.UTC
	defer func() { time.Local = saved }()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cfg := detailConfig(t, now)
	out := run(t, cfg, now)

	var man snapshot.Manifest
	readJSON(t, filepath.Join(out, "manifest.json"), &man)
	if len(man.OptionalFiles) != 5 {
		t.Fatalf("optional files: %+v", man.OptionalFiles)
	}
	for _, f := range man.Files {
		for _, o := range man.OptionalFiles {
			if f.Path == o.Path {
				t.Errorf("%s is in both lists, so an older Monitor would refuse the snapshot", f.Path)
			}
		}
	}

	var sys snapshot.System
	readJSON(t, filepath.Join(out, "system.json"), &sys)
	if sys.OS == nil || sys.OS.Version != "24.04.3 LTS" || *sys.OS.SupportEnds != "2029-05-31" {
		t.Errorf("os: %+v", sys.OS)
	}
	if sys.Kernel.Installed == nil || *sys.Kernel.Installed != "6.8.0-101-generic" {
		t.Errorf("newest kernel: %v", sys.Kernel.Installed)
	}
	if len(sys.Components) != 2 || sys.Components[0].Version != "29.1.3" || sys.Components[1].Version != "9.6p1" {
		t.Errorf("components: %+v", sys.Components)
	}
	if !*sys.Restart.Needed || len(sys.Restart.Packages) != 1 || sys.Policy == nil || *sys.Policy.RestartTime != "18:30" {
		t.Errorf("restart and policy: %+v %+v", sys.Restart, sys.Policy)
	}

	var pk snapshot.Packages
	readJSON(t, filepath.Join(out, "packages.json"), &pk)
	if pk.UpdatesCheckedAt == nil || *pk.UpdatesCheckedAt != "2026-12-06T07:00:00Z" {
		t.Errorf("the time is that of the last complete check, not of the record: %v", pk.UpdatesCheckedAt)
	}
	if pk.Counts.Installed != 5 || *pk.Counts.UpdatesWaiting != 1 || *pk.Counts.SecurityUpdatesWaiting != 1 || pk.Counts.NotChecked != 3 {
		t.Errorf("counts: %+v", pk.Counts)
	}
	for _, p := range pk.Packages {
		if p.Name == "fourpart" && (p.Version != "1.2.3.4" || p.UpdateState != "not checked" || *p.Origin != "other") {
			t.Errorf("fourpart: %+v", p)
		}
	}

	var up snapshot.Updates
	readJSON(t, filepath.Join(out, "updates.json"), &up)
	if len(up.Host.Runs) != 3 {
		t.Fatalf("runs: %+v", up.Host.Runs)
	}
	person, auto, machine := up.Host.Runs[0], up.Host.Runs[1], up.Host.Runs[2]
	if person.By != "person" || person.Outcome != "failed" || person.Counts["installed"] != 2 {
		t.Errorf("person's run: %+v", person)
	}
	if auto.By != "unattended-upgrades" || auto.Counts["upgraded"] != 2 || auto.Counts["removed"] != 1 || *auto.Restart.State != "waiting" || *auto.FinishedAt != "2026-12-04T06:11:30Z" {
		t.Errorf("automatic run: %+v", auto)
	}
	if machine.By != "machine" {
		t.Errorf("machine's run: %+v", machine)
	}
	if len(up.Apps.Changes) != 2 || up.Apps.Changes[0].CompareURL == nil || up.Apps.Changes[0].Title != "Monitor" ||
		*up.Apps.Changes[0].CompareURL != "https://github.com/backbar-dev/monitor/compare/"+commitA+"..."+commitB {
		t.Errorf("app changes: %+v", up.Apps.Changes)
	}

	var jobs snapshot.Scheduled
	readJSON(t, filepath.Join(out, "jobs.json"), &jobs)
	if len(jobs.Jobs) != 4 || jobs.Jobs[0].Title != "Back up every app's data" || !jobs.Jobs[0].Platform || jobs.Jobs[1].LastRun != nil {
		t.Fatalf("jobs: %+v", jobs.Jobs)
	}
	if j := jobs.Jobs[2]; j.LastResult != "succeeded" || j.Reason != nil || *j.LastFinished != "2026-12-06T11:01:00Z" || *j.NextRun != "2026-12-06T14:00:00Z" {
		t.Errorf("a job without a record of its own, with two timers: %+v", j)
	}
	if j := jobs.Jobs[3]; j.LastResult != "skipped" || j.Reason == nil || j.LastSuccess != nil {
		t.Errorf("a job that systemd skipped: %+v", j)
	}

	var day sources.Record
	readJSON(t, filepath.Join(out, "records", "access-daily.json"), &day)
	if len(day.Measures) != 8 || *day.Measures[0].Value != 7 || *day.Measures[1].Value != 31 || day.Measures[7].Name != "ssh_bans_20" ||
		*day.Measures[7].Value != 4 || *day.ObservedAt != "2026-12-06T00:00:00Z" {
		t.Errorf("the daily record: %+v", day)
	}
	if list, _, err := sources.ReadRecords(filepath.Join(out, "records"), now); err != nil || !slices.ContainsFunc(list, func(r sources.Record) bool { return r.ID == "access-daily" }) {
		t.Errorf("the daily record does not pass its own format: %+v %v", list, err)
	}
	cfg.Sources.RecordsDir = filepath.Join(cfg.Sources.HostRoot, "no-records")
	var recs snapshot.Records
	readJSON(t, filepath.Join(run(t, cfg, now.Add(time.Minute)), "records", "index.json"), &recs)
	if recs.Status != "collected" || len(recs.Records) != 1 {
		t.Errorf("a server without an operator's folder still publishes its own record: %+v", recs)
	}

	var v snapshot.Vulnerabilities
	readJSON(t, filepath.Join(out, "vulnerabilities.json"), &v)
	if len(v.Images) != 2 || v.Images[0].Counts.Critical != 1 || v.Images[0].Counts.Fixable != 1 || v.Images[1].Counts != nil {
		t.Fatalf("images: %+v", v.Images)
	}
	if f := v.Images[0].Findings; f[0].Installed != "1.2.3.4" || f[1].Title != nil || *f[1].Fixed != "1.27.5, 1.26.9" {
		t.Errorf("findings: %+v", f)
	}

	var sum snapshot.Summary
	readJSON(t, filepath.Join(out, "summary.json"), &sum)
	if sum.FailedUnits == nil || *sum.FailedUnits.Value != 3 || *sum.SSHBannedNow.Value != 3 {
		t.Errorf("figures: %+v %+v", sum.FailedUnits, sum.SSHBannedNow)
	}

	var idx snapshot.Index
	readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
	for _, s := range idx.Suites {
		if s.Suite != "live-state" && s.Suite != "cis-host" {
			continue
		}
		if len(s.Runs) != 1 || s.Change == nil || s.About == "" {
			t.Fatalf("%s: %+v", s.Suite, s)
		}
		var r snapshot.Run
		readJSON(t, filepath.Join(out, s.Runs[0].Path), &r)
		if s.Suite == "live-state" && (len(r.Results) != 2 || strings.Contains(r.Withheld, "kept on the host") || !strings.Contains(r.Withheld, "an account: 1.")) {
			t.Errorf("live state: %+v", r)
		}
		for _, x := range r.Results {
			switch x.ID {
			case "apparmor":
				if x.Detail == nil || *x.Detail != "41 profiles in force" {
					t.Errorf("detail: %+v", x)
				}
			case "sshd":
				if x.Detail != nil {
					t.Errorf("a detail with an address was published: %s", *x.Detail)
				}
			}
			if x.Exception != nil && x.Exception.Section != "" && (x.Exception.URL == nil || !strings.Contains(*x.Exception.URL, "#"+x.Exception.Section)) {
				t.Errorf("exception: %+v", x.Exception)
			}
		}
	}

	// Nothing private from the server's files, in any file.
	private := []string{"fixtureuser", "fixture-secret-argument", "192.0.2.", "203.0.113.", "198.51.100.", "example.invalid", "Commandline", "Requested-By", "force-confdef"}
	_ = filepath.WalkDir(out, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := os.ReadFile(p)
		for _, s := range private {
			if strings.Contains(string(data), s) {
				t.Errorf("%s holds %q", p, s)
			}
		}
		return nil
	})
}

func TestDetailsAreOffByDefault(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cfg := detailConfig(t, now)
	cfg.Publish.Details = false
	cfg.Sources.LiveState = td("evidence", "live-state.txt")
	out := run(t, cfg, now)
	for _, f := range []string{"system.json", "packages.json", "updates.json", "jobs.json", "vulnerabilities.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); !os.IsNotExist(err) {
			t.Errorf("%s was published", f)
		}
	}
	for _, f := range []string{"manifest.json", "summary.json", "services.json"} {
		data, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"optional_files", "network_received", "ssh_banned", "failed_units", `"hardening"`} {
			if strings.Contains(string(data), s) {
				t.Errorf("%s holds %s", f, s)
			}
		}
	}
	rvWalk(t, out, func(rel string, data []byte) {
		if strings.HasPrefix(rel, "assurance/") && strings.Contains(string(data), `"detail": "`) {
			t.Errorf("%s holds a check's own words", rel)
		}
	})
}

func TestUnchangedFilesAreLinkedAndChangedOnesRebuilt(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cfg := detailConfig(t, now)
	first := run(t, cfg, now)
	second := run(t, cfg, now.Add(30*time.Second))
	same := func(a, b, name string) bool {
		x, err1 := os.Stat(filepath.Join(a, name))
		y, err2 := os.Stat(filepath.Join(b, name))
		if err1 != nil || err2 != nil {
			t.Fatal(name, err1, err2)
		}
		return os.SameFile(x, y)
	}
	for _, f := range []string{"system.json", "packages.json", "updates.json", "jobs.json", "vulnerabilities.json"} {
		if !same(first, second, f) {
			t.Errorf("%s was built again with nothing changed", f)
		}
	}
	p := filepath.Join(cfg.Sources.HostRoot, "var/lib/dpkg/status")
	data, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), "1.2.3.4", "1.2.3.5", 1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	third := run(t, cfg, now.Add(time.Minute))
	if same(second, third, "packages.json") || !same(second, third, "vulnerabilities.json") {
		t.Error("only what changed must be built again")
	}
	// A published file that went missing is built again on the next run.
	if err := os.Remove(filepath.Join(third, "packages.json")); err != nil {
		t.Fatal(err)
	}
	fourth := run(t, cfg, now.Add(90*time.Second))
	var pk snapshot.Packages
	readJSON(t, filepath.Join(fourth, "packages.json"), &pk)
	if pk.Counts.Installed != 5 {
		t.Errorf("packages: %+v", pk.Counts)
	}
}

func TestDetailsWithoutAnySource(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cfg := fixtureConfig(t)
	cfg.Publish.Details, cfg.Sources.HostRoot, cfg.Sources.LiveState = true, t.TempDir(), ""
	out := run(t, cfg, now)
	for f, want := range map[string]string{"packages.json": "unavailable", "jobs.json": "not measured", "vulnerabilities.json": "not measured", "system.json": "measured"} {
		var h snapshot.Head
		readJSON(t, filepath.Join(out, f), &h)
		if h.Status != want || (want != "measured" && h.Reason == "") {
			t.Errorf("%s: %+v", f, h)
		}
	}
	var pk snapshot.Packages
	readJSON(t, filepath.Join(out, "packages.json"), &pk)
	if pk.Counts.UpdatesWaiting != nil {
		t.Error("an unknown number of updates must be null, never zero")
	}
}

// Every row's name can be used in an address, and the other files name the
// same rows.
func TestAppNamesAgreeAcrossFiles(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	cfg := detailConfig(t, now)
	out := run(t, cfg, now)
	var s snapshot.Services
	readJSON(t, filepath.Join(out, "services.json"), &s)
	rows := map[string]bool{}
	for _, a := range s.Apps {
		if rows[a.Name] || !regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`).MatchString(a.Name) {
			t.Errorf("name %q", a.Name)
		}
		rows[a.Name] = true
		main := 0
		for _, c := range a.Containers {
			if c.Main {
				main++
			}
		}
		if len(a.Containers) > 0 && main != 1 {
			t.Errorf("%s has %d main containers", a.Name, main)
		}
	}
	if len(appByName(t, s, "website").Containers) != 2 {
		t.Errorf("website: %+v", appByName(t, s, "website").Containers)
	}
	var up snapshot.Updates
	readJSON(t, filepath.Join(out, "updates.json"), &up)
	for _, c := range up.Apps.Changes {
		if c.App == nil || !rows[*c.App] {
			t.Errorf("change: %+v", c)
		}
	}
}

// A container whose image or account cannot be shown loses that value, and
// the snapshot is still published.
func TestContainerValuesTheGuardRefuses(t *testing.T) {
	g := snapshot.Guard{Literals: []string{"fixtureuser"}}
	s := func(v string) *string { return &v }
	h := func() *snapshot.Hardening {
		return &snapshot.Hardening{User: s("fixtureuser"), AppArmor: "fixtureuser"}
	}
	services := snapshot.Services{Apps: []snapshot.App{{Image: &snapshot.AppImage{Name: "192.0.2.4:5000/app"}, Hardening: h(),
		Containers: []snapshot.AppContainer{{Image: &snapshot.AppImage{Name: "redis", Tag: s("1.2.3.4"), Version: s("fixtureuser")}, Hardening: h()}}}}}
	cleanContainers(&services, g)
	data, _ := json.Marshal(services)
	if err := g.Check(data); err != nil {
		t.Error(err)
	}
	c := services.Apps[0].Containers[0]
	if services.Apps[0].Image != nil || *c.Image.Tag != "1.2.3.4" || c.Image.Version != nil || c.Hardening.User != nil || c.Hardening.AppArmor != "custom" {
		t.Errorf("%s", data)
	}
}

// The weekly host audit's results are published with the details, and are not
// read without them.
func TestHostAuditIsPublishedWithTheDetails(t *testing.T) {
	for _, on := range []bool{true, false} {
		cfg := detailConfig(t, auditTime.Add(time.Hour))
		cfg.Publish.Details = on
		dir := t.TempDir()
		for _, name := range []string{"lynis-report.dat", "docker-bench.json"} {
			data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "evidence", "host-audit", name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(filepath.Join(dir, name), auditTime, auditTime); err != nil {
				t.Fatal(err)
			}
		}
		if on {
			cfg.Sources.HostAudit = dir
		}
		out, err := Run(cfg, Options{Now: func() time.Time { return auditTime.Add(time.Hour) }, Sleep: func(time.Duration) {}})
		if err != nil {
			t.Fatal(err)
		}
		var idx snapshot.Index
		readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
		for _, s := range idx.Suites {
			if s.Suite != "lynis" && s.Suite != "docker-host" {
				continue
			}
			if !on {
				if s.Status != "not yet checked" {
					t.Errorf("off: %+v", s)
				}
				continue
			}
			if s.LastSuccess == nil {
				t.Fatalf("%s: %+v", s.Suite, s.LastAttempt)
			}
			var run snapshot.Run
			readJSON(t, filepath.Join(out, s.LastSuccess.Path), &run)
			rows := map[string]snapshot.Result{}
			for _, r := range run.Results {
				rows[r.ID] = r
			}
			if s.Suite == "lynis" {
				w, g := rows["PKGS-7392"], rows["KRNL-5820"]
				if run.Score.Numerator != 61 || w.Result != snapshot.Fail || !strings.HasPrefix(*w.Detail, "Warning: Found one or more vulnerable packages. Suggestion: Update ") ||
					g.Result != snapshot.Pass || !strings.HasPrefix(*g.Detail, "Suggestion: ") || run.Counts.NotApplicable == 0 {
					t.Errorf("%+v %+v %q %q", run.Score, run.Counts, *w.Detail, *g.Detail)
				}
			} else if rows["1.1.2"].Detail != nil || rows["5.2"].Result != snapshot.Fail || *rows["5.2"].Detail != "Containers with no AppArmorProfile: app1" ||
				rows["1.1.12"].Title != "Ensure auditing is configured for Dockerfiles and directories - /etc/containerd/config.toml" ||
				run.Counts != (snapshot.Counts{Pass: 50, Fail: 29, NotChecked: 38}) {
				t.Errorf("%+v %+v", run.Counts, rows["1.1.12"])
			}
		}
	}
}

var auditTime = time.Date(2026, 12, 29, 1, 31, 5, 0, time.UTC)

// Results that are refused give the refusal's reason, not "has not run yet".
func TestDamagedHostAuditSaysWhy(t *testing.T) {
	cfg := detailConfig(t, auditTime.Add(time.Hour))
	cfg.Publish.Details = true
	cfg.Sources.HostAudit = t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg.Sources.HostAudit, "docker-bench.json"), []byte(`{"tests":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := Run(cfg, Options{Now: func() time.Time { return auditTime.Add(time.Hour) }, Sleep: func(time.Duration) {}})
	if err != nil {
		t.Fatal(err)
	}
	var idx snapshot.Index
	readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
	for _, s := range idx.Suites {
		if s.Suite == "docker-host" && s.Reason != "The results were not in the expected format." {
			t.Errorf("%q", s.Reason)
		}
		if s.Suite == "lynis" && !strings.Contains(s.Reason, "not switched on") {
			t.Errorf("%q", s.Reason)
		}
	}
}

// Docker's own file says "starting" for as long as a container runs, so the
// health and the identity mode come from Machine's record or not at all.
func TestHealthIsTheRecordsNeverDockersFile(t *testing.T) {
	now := fixedNow
	id, begun := strings.Repeat("7", 64), "2026-12-06T09:00:00.5Z"
	app := func(details, record bool) map[string]any {
		cfg := detailConfig(t, now)
		cfg.Publish.Details = details
		cfg.Sources.DockerRoot = t.TempDir()
		put(t, cfg.Sources.DockerRoot, "containers/"+id+"/config.v2.json", `{"State":{"Running":true,"StartedAt":"`+begun+`",
			"Health":{"Status":"starting","Log":[{"End":"2026-12-06T11:59:00Z","Output":"gateway-assertion=off\n"}]}},
			"Config":{"Labels":{"com.docker.compose.project":"deploy","com.docker.compose.service":"monitor"}}}`)
		if record {
			put(t, cfg.Sources.HostRoot, "var/lib/backbar-monitor/host-records/status.json", fmt.Sprintf(`{"schema":"backbar.host-record/1",
				"time":%d,"timers":[],"failed":[],"every":300,"containers_at":%[1]d,"containers":[{"id":%q,"started":%q,"health":"healthy",
				"identity":"enforce","identity_at":"2026-12-06T11:59:30.7Z"}]}`, now.Unix()-20, id, begun))
		}
		return appOf(t, run(t, cfg, now), "monitor")
	}
	a := app(true, true)
	if a["health"] != "healthy" || a["health_at"] != "2026-12-06T11:59:40Z" || a["health_reason"] != nil || a["identity_reason"] != nil {
		t.Errorf("health: %v", a)
	}
	if ic, _ := a["identity_check"].(map[string]any); ic["mode"] != "enforce" || ic["reported_at"] != "2026-12-06T11:59:30Z" {
		t.Errorf("identity: %v", a["identity_check"])
	}
	if c := a["containers"].([]any)[0].(map[string]any); c["health"] != "healthy" || c["health_at"] == nil {
		t.Errorf("container: %v", c)
	}
	a = app(true, false)
	if a["health"] != nil || a["health_reason"] == nil || a["identity_check"] != nil || a["identity_reason"] == nil {
		t.Errorf("without a record: %v", a)
	}
	if c := a["containers"].([]any)[0].(map[string]any); c["health"] != nil || c["health_reason"] == nil {
		t.Errorf("container without a record: %v", c)
	}
	a = app(false, true)
	if a["identity_check"] != nil || a["health"] != nil || a["health_reason"] != nil || a["identity_reason"] != nil {
		t.Errorf("without the details: %v", a)
	}
}

// The identity mode is the main container's own. Another service of the app
// may report one, and it is never taken for the app's; nor is the mode of one
// snapshot carried into the next.
func TestTheIdentityModeIsNeverBorrowed(t *testing.T) {
	now := fixedNow
	main, helper, begun := strings.Repeat("7", 64), strings.Repeat("8", 64), "2026-12-06T09:00:00.5Z"
	cfg := detailConfig(t, now)
	cfg.Sources.DockerRoot = t.TempDir()
	for i := range cfg.Apps {
		if cfg.Apps[i].Name == "monitor" {
			cfg.Apps[i].Services = []string{"monitor", "monitor-helper"}
		}
	}
	for id, service := range map[string]string{main: "monitor", helper: "monitor-helper"} {
		put(t, cfg.Sources.DockerRoot, "containers/"+id+"/config.v2.json", `{"State":{"Running":true,"StartedAt":"`+begun+`"},
			"Config":{"Labels":{"com.docker.compose.project":"deploy","com.docker.compose.service":"`+service+`"}}}`)
	}
	snap := func(at time.Time, mode string) map[string]any {
		put(t, cfg.Sources.HostRoot, "var/lib/backbar-monitor/host-records/status.json", fmt.Sprintf(`{"schema":"backbar.host-record/1",
			"time":%d,"timers":[],"failed":[],"every":300,"containers_at":%[1]d,"containers":[
			{"id":%q,"started":%q,"health":"healthy","identity":%s,"identity_at":%[5]q},
			{"id":%[6]q,"started":%[3]q,"health":"healthy","identity":"warn","identity_at":%[5]q}]}`,
			at.Unix()-20, main, begun, mode, at.Add(-30*time.Second).Format(time.RFC3339), helper))
		return appOf(t, run(t, cfg, at), "monitor")
	}
	a := snap(now, `"enforce"`)
	if ic, _ := a["identity_check"].(map[string]any); ic["mode"] != "enforce" {
		t.Fatalf("%v", a["identity_check"])
	}
	if n := len(a["containers"].([]any)); n != 2 {
		t.Fatalf("%d containers", n)
	}
	a = snap(now.Add(time.Minute), "null")
	if a["identity_check"] != nil || a["identity_reason"] != "The app does not report this." {
		t.Errorf("%v %v", a["identity_check"], a["identity_reason"])
	}
}
