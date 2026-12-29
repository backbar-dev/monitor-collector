package details

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

// What cannot be read is unknown: null with a reason, never zero, empty or
// "no". A folder where a file should be, or a file where a folder should be,
// is a read error for every account, root included.

var now = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func source(t *testing.T) Source {
	return Source{Root: t.TempDir(), ProcRoot: "/absent", SiteApplied: "/absent", StateDir: t.TempDir(), Now: now}
}

func put(t *testing.T, s Source, path, text string) {
	t.Helper()
	p := s.path(path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func folder(t *testing.T, s Source, path string) {
	t.Helper()
	if err := os.MkdirAll(s.path(path), 0o755); err != nil {
		t.Fatal(err)
	}
}

func putRecord(t *testing.T, s Source, name string, v map[string]any) {
	t.Helper()
	v["schema"], v["time"] = RecordSchema, now.Unix()
	data, _ := json.Marshal(v)
	put(t, s, "/var/lib/backbar-monitor/host-records/"+name, string(data))
}

func missing(h snapshot.Head, field string) bool {
	for _, m := range h.Missing {
		if m.Field == field && m.Reason != "" {
			return true
		}
	}
	return false
}

const upgrade = "Start-Date: 2026-12-04  06:10:00\nCommandline: /usr/bin/unattended-upgrade\nUpgrade: libc6:amd64 (2.39-0ubuntu8.5, 2.39-0ubuntu8.6)\nEnd-Date: 2026-12-04  06:10:20\n"

func TestRestartUnknownIsNotNo(t *testing.T) {
	boot := []int64{now.Add(-30 * 24 * time.Hour).Unix()}
	for _, c := range []struct {
		name          string
		set           func(Source)
		needed        string
		packages, gap string // gap is the field that must be named as missing
		state         string
	}{
		{"no marker", func(Source) {}, "false", "[]", "", "not needed"},
		{"marker unreadable", func(s Source) { put(t, s, "/run", "") }, "null", "null", "restart", ""},
		{"list unreadable", func(s Source) { put(t, s, rebootRequired, ""); folder(t, s, rebootPackages) }, "true", "null", "restart.packages", ""},
		{"list absent", func(s Source) { put(t, s, rebootRequired, "") }, "true", "null", "restart.packages", ""},
		{"asked for", func(s Source) { put(t, s, rebootRequired, ""); put(t, s, rebootPackages, "libc6\n") }, "true", `["libc6"]`, "", "waiting"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := source(t)
			c.set(s)
			put(t, s, "/var/log/apt/history.log", upgrade)
			d := s.System(0, "")
			needed, _ := json.Marshal(d.Restart.Needed)
			packages, _ := json.Marshal(d.Restart.Packages)
			if string(needed) != c.needed || string(packages) != c.packages {
				t.Errorf("needed %s, packages %s", needed, packages)
			}
			for _, f := range []string{"restart", "restart.packages"} {
				if missing(d.Head, f) != (f == c.gap) {
					t.Errorf("missing %s: %+v", f, d.Missing)
				}
			}
			got := s.Updates(boot, nil).Host.Runs[0].Restart.State
			if (got == nil) != (c.state == "") || got != nil && *got != c.state {
				t.Errorf("the run's restart: %v", got)
			}
		})
	}
}

func TestRestartOfARunBeforeTheFirstStartOnRecord(t *testing.T) {
	s := source(t)
	put(t, s, "/var/log/apt/history.log", upgrade)
	if r := s.Updates(nil, nil).Host.Runs[0].Restart; r.State != nil {
		t.Errorf("with no start known: %v", *r.State)
	}
	first, second := now.Add(-time.Hour).Unix(), now.Add(-time.Minute).Unix()
	if r := s.Updates([]int64{first, second}, nil).Host.Runs[0].Restart; *r.State != "restarted" || r.At != nil {
		t.Errorf("before the first start: %+v", r)
	}
	if r := s.Updates([]int64{1, first}, nil).Host.Runs[0].Restart; *r.State != "restarted" || r.At == nil {
		t.Errorf("between two starts: %+v", r)
	}
}

func TestAptHistoryUnreadableIsNotEmpty(t *testing.T) {
	s := source(t)
	if h := s.Updates(nil, nil).Host; h.Status != snapshot.NotMeasured {
		t.Errorf("no folder: %+v", h)
	}
	put(t, s, "/var/log/apt", "")
	if h := s.Updates(nil, nil).Host; h.Status != snapshot.Unavailable || h.Reason == "" {
		t.Errorf("folder unreadable: %+v", h)
	}
	s = source(t)
	put(t, s, "/var/log/apt/history.log", upgrade)
	folder(t, s, "/var/log/apt/history.log.1.gz")
	if h := s.Updates(nil, nil).Host; len(h.Runs) != 1 || h.Reason == "" {
		t.Errorf("one file unreadable: %+v", h)
	}
	s = source(t)
	put(t, s, "/var/log/apt/history.log", strings.Replace(upgrade, "2026-12-04  06:10:00", "yesterday", 1)+"\n"+upgrade)
	if h := s.Updates(nil, nil).Host; len(h.Runs) != 1 || h.Reason == "" {
		t.Errorf("a change without a time: %+v", h)
	}
}

func TestPackagesUnreadableAreNamed(t *testing.T) {
	s := source(t)
	put(t, s, dpkgStatus, "Package: good\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n\n"+
		"Package: bad\nStatus: install ok installed\nArchitecture: all\nVersion: not a version\n\n"+
		"Package: gone\nStatus: deinstall ok config-files\nArchitecture: all\nVersion: 1\n")
	putRecord(t, s, packagesRecord, map[string]any{"checked": now.Unix(), "packages": map[string]any{
		"good:all": map[string]any{"version": "1", "origin": "Ubuntu", "update": "not a version"}}})
	d := s.Packages()
	if d.Counts.Installed != 1 || !missing(d.Head, "packages") {
		t.Errorf("%+v %+v", d.Counts, d.Missing)
	}
	if d.Packages[0].UpdateState != snapshot.UpdateNotChecked || d.Counts.NotChecked != 1 {
		t.Errorf("an update that cannot be read is not \"current\": %+v", d.Packages[0])
	}
	if sys := source(t).System(0, ""); !missing(sys.Head, "components") {
		t.Errorf("components: %+v", sys.Missing)
	}
}

func TestJobsAndImagesUnknown(t *testing.T) {
	s := source(t)
	s.JobResults = t.TempDir()
	if err := os.Mkdir(filepath.Join(s.JobResults, "backup.service.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	putRecord(t, s, statusFile, map[string]any{"timers": []any{
		map[string]any{"unit": "backup.service"}, map[string]any{"unit": "fstrim.service"}}, "failed": nil})
	j := s.Jobs()
	if j.FailedUnits != nil || !missing(j.Head, "failed_units") {
		t.Errorf("failed units: %+v %+v", j.FailedUnits, j.Missing)
	}
	if j.Jobs[0].Reason == nil || j.Jobs[1].Reason != nil {
		t.Errorf("an unreadable job record must say so, and an absent one must not: %+v", j.Jobs)
	}
	putRecord(t, s, vulnsFile, map[string]any{"images": []any{
		map[string]any{"ref": "redis:8", "scanned": true, "services": nil}, map[string]any{"ref": "", "scanned": false}}})
	v := s.Vulnerabilities()
	if len(v.Images) != 1 || v.Images[0].Services != nil || v.Images[0].Apps != nil || !missing(v.Head, "images") {
		t.Errorf("%+v %+v", v.Images, v.Missing)
	}
}

func TestNoCompleteCheckIsNotUpToDate(t *testing.T) {
	s := source(t)
	put(t, s, dpkgStatus, "Package: good\nStatus: install ok installed\nArchitecture: all\nVersion: 1\n")
	putRecord(t, s, packagesRecord, map[string]any{"checked": 0, "packages": map[string]any{"good:all": map[string]any{"version": "1", "origin": "Ubuntu"}}})
	d := s.Packages()
	if d.UpdatesStatus != snapshot.NotMeasured || d.UpdatesCheckedAt != nil || d.Counts.UpdatesWaiting != nil || !missing(d.Head, "updates_checked_at") {
		t.Errorf("%+v", d.Head)
	}
	if p := d.Packages[0]; p.UpdateState != snapshot.UpdateNotChecked || *p.Origin != "Ubuntu" {
		t.Errorf("%+v", p)
	}
}

func TestOnlyTheProgramSaysWhoChangedThePackages(t *testing.T) {
	for command, want := range map[string]string{
		"/usr/bin/unattended-upgrade":                     ByUnattended,
		"/usr/bin/python3 /usr/bin/unattended-upgrade -v": ByUnattended,
		"apt install unattended-upgrades":                 ByPerson,
		"apt-get purge unattended-upgrades":               ByPerson,
		"apt install -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold vps-trim":                  ByPerson,
		"/usr/bin/apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install docker-ce": ByMachine,
		"apt-get purge --autoremove -y -q --no-install-recommends snapd":                                              ByMachine,
	} {
		if got := actor(command, true); got != want {
			t.Errorf("%s: %s", command, got)
		}
	}
	if got := actor("", false); got != ByUnknown {
		t.Errorf("no command: %s", got)
	}
}

func TestOnlyTheNewestStepCanStillBeAtWork(t *testing.T) {
	s := source(t)
	begun := "Start-Date: 2026-12-06  11:50:00\nCommandline: apt upgrade\nUpgrade: a1:all (1, 2)\n"
	put(t, s, "/var/log/apt/history.log", begun)
	saved := time.Local
	time.Local = time.UTC
	defer func() { time.Local = saved }()
	if h := s.Updates(nil, nil).Host; len(h.Runs) != 0 {
		t.Errorf("still at work: %+v", h.Runs)
	}
	put(t, s, "/var/log/apt/history.log", begun+"\nStart-Date: 2026-12-06  11:55:00\nInstall: b1:all (1)\nEnd-Date: 2026-12-06  11:55:09\n")
	if h := s.Updates(nil, nil).Host; len(h.Runs) != 2 || h.Runs[1].Outcome != "interrupted" {
		t.Errorf("a later step shows that the first was cut short: %+v", h.Runs)
	}
}

func TestAJobWhoseNameIsRefusedIsCounted(t *testing.T) {
	s := source(t)
	putRecord(t, s, statusFile, map[string]any{"failed": []string{}, "timers": []any{
		map[string]any{"unit": "ssh@7-203.0.113.9:22-198.51.100.7:5555.service"}, map[string]any{"unit": "name@instance.service"}}})
	j := s.Jobs()
	if len(j.Jobs) != 1 || j.Jobs[0].Unit != "name@instance.service" || !missing(j.Head, "jobs") {
		t.Errorf("%+v %+v", j.Jobs, j.Missing)
	}
}

func TestRefusedTitlesVersionsAndChangesAreCounted(t *testing.T) {
	s := source(t)
	s.Guard = snapshot.Guard{Literals: []string{"198.51.100.7"}}
	finding := func(title, fixed string) map[string]any {
		return map[string]any{"id": "CVE-2026-1", "package": "jackson", "installed": "2.8", "severity": "HIGH", "title": title, "fixed": fixed}
	}
	putRecord(t, s, vulnsFile, map[string]any{"version": "0.70.0", "images": []any{map[string]any{"ref": "app:1", "scanned": true, "findings": []any{
		finding("Fault before 1.2.3.4", "2.9.10.7, 2.8.11.5"), finding("Plain", "198.51.100.7")}}}})
	v := s.Vulnerabilities()
	f := v.Images[0].Findings
	if len(f) != 2 || f[0].Fixed == nil || *f[0].Fixed != "2.9.10.7, 2.8.11.5" || f[0].Title != nil || f[1].Fixed != nil {
		t.Errorf("%+v", f)
	}
	if !missing(v.Head, "images.findings.title") || !missing(v.Head, "images.findings.fixed") {
		t.Errorf("%+v", v.Missing)
	}

	change := func(image, version string) map[string]any {
		return map[string]any{"at": now.Unix() - 60, "service": "app", "image": image, "to": map[string]any{"version": version}}
	}
	putRecord(t, s, imagesFile, map[string]any{"since": now.Unix() - 900, "changes": []any{
		change("203.0.113.4:5000/app:1", "1.0"), change("app:1", "not a version"), change("app:1", "1.0")}})
	put(t, s, "/var/log/apt/history.log", "Start-Date: 2026-12-05  11:50:00\nCommandline: apt upgrade\nUpgrade: a1:all (198.51.100.7, 2)\nEnd-Date: 2026-12-05  11:51:00\n")
	u := s.Updates(nil, nil)
	if len(u.Apps.Changes) != 2 || u.Apps.ChangesLeftOut != 1 || !missing(u.Head, "apps.changes.version") || !missing(u.Head, "host.runs.changes") {
		t.Errorf("%+v %+v", u.Apps, u.Missing)
	}
}
