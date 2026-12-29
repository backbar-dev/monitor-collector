package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
)

// auditConfig is a server whose weekly host audit ran, with real output of
// each tool, and whose release has the texts.
func auditConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := detailConfig(t, auditTime.Add(time.Hour))
	cfg.Sources.HostAudit = t.TempDir()
	cfg.Sources.Catalogue = t.TempDir()
	for from, to := range map[string]string{"evidence/host-audit": cfg.Sources.HostAudit, "catalogue": cfg.Sources.Catalogue} {
		names, err := filepath.Glob(filepath.Join("..", "..", "testdata", from, "*"))
		if err != nil || len(names) == 0 {
			t.Fatal(from, err)
		}
		for _, n := range names {
			data, err := os.ReadFile(n)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(to, filepath.Base(n))
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, auditTime, auditTime); err != nil {
				t.Fatal(err)
			}
		}
	}
	return cfg
}

func suites(t *testing.T, out string) map[string]snapshot.SuiteEntry {
	t.Helper()
	var idx snapshot.Index
	readJSON(t, filepath.Join(out, "assurance", "index.json"), &idx)
	m := map[string]snapshot.SuiteEntry{}
	for _, s := range idx.Suites {
		m[s.Suite] = s
	}
	return m
}

func theRun(t *testing.T, out string, s snapshot.SuiteEntry) *snapshot.Run {
	t.Helper()
	if s.LastSuccess == nil {
		t.Fatalf("%s: %q %+v", s.Suite, s.Reason, s.LastAttempt)
	}
	var r snapshot.Run
	readJSON(t, filepath.Join(out, s.LastSuccess.Path), &r)
	return &r
}

func TestTheContainersAndSSHAreShownCheckByCheck(t *testing.T) {
	saved := time.Local
	time.Local = time.UTC // Lynis writes the server's own time
	defer func() { time.Local = saved }()
	cfg := auditConfig(t)
	now := auditTime.Add(time.Hour)
	out := run(t, cfg, now)
	all := suites(t, out)

	policy := theRun(t, out, all["container-policy"])
	if policy.Started == nil || policy.TestedOn != "this server" || policy.Counts.Fail != 1 || policy.Counts.Pass < 90 {
		t.Errorf("%+v", policy.Counts)
	}
	seen := map[string]bool{}
	for _, r := range policy.Results {
		if seen[r.Service+"/"+r.ID] || r.Service == "" || strings.HasPrefix(r.Title, "Container check") || r.Section == nil {
			t.Errorf("%+v", r)
		}
		seen[r.Service+"/"+r.ID] = true
		if r.Result == snapshot.Fail && (r.ID != "read_only" || r.Title != "The container's own files are read-only") {
			t.Errorf("%+v", r)
		}
		if r.ID == "binds_in_release" {
			t.Error("a check that a running container always passes is shown as passed")
		}
	}

	ssh := theRun(t, out, all["ssh"])
	data, _ := json.Marshal(ssh)
	if ssh.Counts.Pass != 1 || ssh.Counts.Fail != 3 || strings.Contains(string(data), "yGsEs5JQ") || strings.Contains(string(data), "fingerprint\"") {
		t.Errorf("%s", data)
	}
	for _, r := range ssh.Results {
		if r.Detail == nil || r.ID == "enc" && !strings.HasPrefix(*r.Detail, "Safe: chacha20-poly1305, ") ||
			r.ID == "mac" && !strings.HasPrefix(*r.Detail, "Weak or unsafe: umac-64-etm (using small 64-bit tag size)") {
			t.Errorf("%s: %v", r.ID, r.Detail)
		}
	}

	lynis := theRun(t, out, all["lynis"])
	if lynis.Started == nil || len(lynis.Missing) != 0 {
		t.Errorf("lynis: %v %v", lynis.Started, lynis.Missing)
	}

	var man snapshot.Manifest
	readJSON(t, filepath.Join(out, "manifest.json"), &man)
	n := 0
	for _, f := range man.OptionalFiles {
		if strings.HasPrefix(f.Path, "catalogue/") {
			n++
		}
	}
	var texts snapshot.CheckCatalogue
	readJSON(t, filepath.Join(out, all["container-policy"].Catalogue), &texts)
	if n != 2 || texts.Kind != snapshot.KindCatalogue || texts.Schema != snapshot.Schema || len(texts.LeftOut) == 0 || all["docker-host"].Catalogue != "" {
		t.Errorf("%d %q %+v", n, texts.Kind, texts.LeftOut)
	}

	// The next snapshot links the texts, and has them in its list again.
	out = run(t, cfg, now.Add(time.Minute))
	if suites(t, out)["ssh"].Catalogue != "catalogue/ssh.json" {
		t.Error("the second snapshot lost the texts")
	}
}

// Without the details nothing of this is there.
func TestWithoutDetailsTheNewSuiteIsAbsent(t *testing.T) {
	cfg := auditConfig(t)
	cfg.Publish.Details = false
	out := run(t, cfg, auditTime.Add(time.Hour))
	all := suites(t, out)
	if _, ok := all["ssh"]; ok || all["container-policy"].LastSuccess != nil || all["container-policy"].Catalogue != "" {
		t.Errorf("%+v", all["container-policy"])
	}
	if _, err := os.Stat(filepath.Join(out, "catalogue")); err == nil {
		t.Error("the texts are published")
	}
}

// A name of this server in the texts keeps that file back, and nothing else.
func TestTextsThatNameThisServerAreHeldBack(t *testing.T) {
	cfg := auditConfig(t)
	p := filepath.Join(cfg.Sources.Catalogue, "ssh.json")
	data, _ := os.ReadFile(p)
	if err := os.WriteFile(filepath.Join(cfg.Sources.HostRoot, "etc/passwd"), []byte("x:x:1500:1500::/home/x:/bin/sh\nmargaret:x:1501:1501::/home/m:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Every ") {
		t.Fatal("the text changed")
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(data), "Every ", "Margaret and every ", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	all := suites(t, run(t, cfg, auditTime.Add(time.Hour)))
	if all["ssh"].Catalogue != "" || all["ssh"].LastSuccess == nil || all["container-policy"].Catalogue == "" {
		t.Errorf("%+v", all["ssh"])
	}
}

func TestWhyASuiteHasNoRun(t *testing.T) {
	cfg := detailConfig(t, auditTime)
	cfg.Sources.HostAudit = t.TempDir()
	out := run(t, cfg, auditTime.Add(time.Hour))
	for id, s := range suites(t, out) {
		if s.LastSuccess == nil && s.Reason == "" {
			t.Errorf("%s has no run and no reason", id)
		}
	}
}

const gatewayFile = `{"schema":"backbar.gateway-checks/1","commit":"45173e372a3f7e4aff4bc57e373e6fc62e4700f3","checks":[
{"name":"e2e","result":"success","started":"2026-12-28T08:13:27Z","completed":"2026-12-28T08:17:16Z","url":"https://github.com/backbar-dev/interlock/actions/runs/52254546206/job/161593432619"},
{"name":"fuzz","result":"failure","started":"2026-12-28T08:13:26Z","completed":"2026-12-28T08:16:08Z","url":"https://github.com/backbar-dev/interlock/actions/runs/52254546206/job/161593432562"}]}`

func TestTheGatewaysChecksCountOnlyForTheCommitThatRuns(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.json")
	if err := os.WriteFile(p, []byte(gatewayFile), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := sources.ParseGatewayChecks(p, auditTime)
	if err != nil {
		t.Fatal(err)
	}
	if r.TestedOn != "GitHub" || r.Counts.Pass != 1 || r.Counts.Fail != 1 || *r.Started != "2026-12-28T08:13:26Z" || *r.Completed != "2026-12-28T08:17:16Z" {
		t.Errorf("%+v", r)
	}
	for _, bad := range []string{strings.Replace(gatewayFile, "github.com/backbar-dev", "example.org", 1), strings.Replace(gatewayFile, "fuzz", "e2e", 1),
		strings.Replace(gatewayFile, "45173e37", "main", 1)} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sources.ParseGatewayChecks(p, auditTime); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}

	// The fixture server runs no gateway, so the result says nothing of it.
	if err := os.WriteFile(p, []byte(gatewayFile), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := detailConfig(t, auditTime)
	cfg.Sources.GatewayChecks = p
	s := suites(t, run(t, cfg, auditTime.Add(time.Hour)))["gateway"]
	if s.LastSuccess != nil || len(s.Runs) != 0 || !strings.Contains(s.Reason, "another version") {
		t.Errorf("%+v", s)
	}
	c := host.Container{Service: "auth", Running: true, Source: "https://github.com/backbar-dev/interlock", Revision: "45173e372a3f7e4aff4bc57e373e6fc62e4700f3"}
	demo := c
	demo.Service = "auth-demo"
	if gatewayCommit([]host.Container{demo}) != "" || gatewayCommit([]host.Container{demo, c}) != c.Revision {
		t.Error("only the server's own gateway counts")
	}
}

func TestTheOwnersWordsAboutAnApp(t *testing.T) {
	cfg := detailConfig(t, auditTime)
	no := false
	cfg.Apps[0].Purpose = "It lends equipment."
	cfg.Apps[0].Backup = &config.Applies{Applies: &no, Note: "It holds demonstration data."}
	var s snapshot.Services
	readJSON(t, filepath.Join(run(t, cfg, auditTime.Add(time.Hour)), "services.json"), &s)
	for _, a := range s.Apps {
		if a.Name == cfg.Apps[0].Name {
			if a.Purpose == nil || a.Backup.Applies == nil || *a.Backup.Applies || *a.Backup.Note != "It holds demonstration data." {
				t.Errorf("%+v", a)
			}
			if a.Identity.Applies != nil || a.Identity.Note == nil {
				t.Errorf("identity: %+v", a.Identity)
			}
		}
	}
}

// Texts may be shown only with their licence, so a file without one is not
// published, and its suite names none.
func TestTextsWithoutALicenceNoticeAreRefused(t *testing.T) {
	cfg := auditConfig(t)
	p := filepath.Join(cfg.Sources.Catalogue, "ssh.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var c snapshot.CheckCatalogue
	if err := json.Unmarshal(data, &c); err != nil || c.Source.Notice == "" {
		t.Fatal(err, "the fixture has no notice")
	}
	c.Source.Notice = ""
	data, _ = json.Marshal(c)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	all := suites(t, run(t, cfg, auditTime.Add(time.Hour)))
	if all["ssh"].Catalogue != "" || all["ssh"].LastSuccess == nil || all["container-policy"].Catalogue == "" {
		t.Errorf("%+v", all["ssh"])
	}
}
