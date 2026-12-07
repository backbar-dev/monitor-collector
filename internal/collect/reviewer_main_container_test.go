package collect

// Reviewer tests for round 2, section 3: the app's main container is the
// one whose Compose service is the app's name. When that container is
// stopped, the declaration reads "not running" with last_seen, never
// "refused"; "refused" is kept for a label that breaks a rule. An app with
// no service of its own name never has another image's label parsed.

import (
	"strings"
	"testing"
)

const rvNotRunningReason = "The app's main container is not running, so its declaration is not shown."

func rvCheckNotRunning(t *testing.T, a map[string]any, wantLastSeen any) {
	t.Helper()
	decl := rvObj(a["declaration"])
	if decl["status"] != "not running" || decl["reason"] != rvNotRunningReason {
		t.Errorf("declaration of a stopped main container: %v", decl)
	}
	for _, k := range []string{"schema", "data_class", "outbound", "smtp", "roles", "member_groups", "public_paths", "webhooks"} {
		if v, ok := decl[k]; ok && v != nil {
			t.Errorf("a stopped main container's declaration publishes %s = %v", k, v)
		}
	}
	if a["started_at"] != nil {
		t.Errorf("started_at of a stopped container = %v", a["started_at"])
	}
	got, ok := a["last_seen"]
	if !ok {
		t.Errorf("a stopped main container has no last_seen field")
		return
	}
	if wantLastSeen == nil {
		if got != nil {
			t.Errorf("last_seen = %v, want null", got)
		}
		return
	}
	if !rvTime(t, got).Equal(rvTime(t, wantLastSeen)) || !strings.HasSuffix(rvStr(got), "Z") || strings.Contains(rvStr(got), ".") {
		t.Errorf("last_seen = %v, want %v in UTC to the second", got, wantLastSeen)
	}
}

func TestReviewerStoppedMainContainer(t *testing.T) {
	bad := rvDecl(func(d map[string]any) { d["outbound"] = []any{"203.0.113.5"} })
	cases := map[string]struct {
		label, finished string
		lastSeen        any
	}{
		"valid label":              {rvDecl(nil), "2026-12-06T10:00:00.5+00:00", "2026-12-06T10:00:00Z"},
		"label that breaks a rule": {bad, "2026-12-06T10:00:00Z", "2026-12-06T10:00:00Z"},
		"no label":                 {"", "2026-12-06T10:00:00Z", "2026-12-06T10:00:00Z"},
		"in another time zone":     {rvDecl(nil), "2026-12-06T21:00:00+11:00", "2026-12-06T10:00:00Z"},
		"FinishedAt unknown":       {rvDecl(nil), "0001-01-01T00:00:00Z", nil},
		"FinishedAt in the future": {rvDecl(nil), "2026-12-06T15:00:00Z", nil},
		"FinishedAt malformed":     {rvDecl(nil), "yesterday", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(ctr *rvCtr) {
				ctr.Running, ctr.FinishedAt = false, c.finished
				if c.label != "" {
					ctr.Labels[rvDeclLabel] = c.label
				}
			}))
			out := rvRun(t, cfg, fixedNow)
			rvCheckNotRunning(t, rvApp(t, out, "monitor"), c.lastSeen)
			rvNoNeedles(t, out, "published", rvDeclNeedles)
		})
	}
}

// A running main container with a label that breaks a rule is still
// refused, and has no last_seen.
func TestReviewerRunningMainContainerBadLabelRefused(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(ctr *rvCtr) {
		ctr.Labels[rvDeclLabel] = rvDecl(func(d map[string]any) { d["data_class"] = "secret" })
		ctr.FinishedAt = "2026-12-05T10:00:00Z"
	}))
	out := rvRun(t, cfg, fixedNow)
	a := rvApp(t, out, "monitor")
	if d := rvObj(a["declaration"]); d["status"] != "refused" {
		t.Errorf("a running container's bad label: %v", d)
	}
	if a["last_seen"] != nil {
		t.Errorf("a running container has last_seen %v", a["last_seen"])
	}
}

// The main container is the one named after the app, even when it is
// stopped and another of the app's services is running with a label.
func TestReviewerMainContainerIsNamedAfterTheApp(t *testing.T) {
	cfg := fixtureConfig(t)
	for i := range cfg.Apps {
		if cfg.Apps[i].Name == "monitor" {
			cfg.Apps[i].Services = []string{"monitor-worker", "monitor"}
		}
	}
	ctrs := rvWithMonitor(func(ctr *rvCtr) {
		ctr.Running, ctr.FinishedAt = false, "2026-12-06T10:00:00Z"
		ctr.Labels[rvDeclLabel] = rvDecl(nil)
	})
	ctrs = append(ctrs, rvCtr{ID: rvID('f'), Service: "monitor-worker", Running: true, StartedAt: "2026-12-06T08:00:00Z",
		Image: "sha256:" + strings.Repeat("9a", 32), HostConfig: rvS(rvHostConfig),
		Labels: map[string]string{rvDeclLabel: rvDecl(nil)}})
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", ctrs)
	out := rvRun(t, cfg, fixedNow)
	rvCheckNotRunning(t, rvApp(t, out, "monitor"), "2026-12-06T10:00:00Z")
}

// An app with no service of its own name never has another image's label
// parsed: website's main container falls back to caddy, whose label must
// be neither declared nor refused for website.
func TestReviewerFallbackContainerLabelNotParsed(t *testing.T) {
	for name, label := range map[string]string{
		"a label naming the app":    rvDecl(func(d map[string]any) { d["name"] = "website" }),
		"a label naming caddy":      rvDecl(func(d map[string]any) { d["name"] = "caddy" }),
		"a label that breaks rules": "{not json",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			ctrs := rvBaseCtrs()
			ctrs[1].Labels[rvDeclLabel] = label // caddy
			cfg.Sources.DockerRoot = rvWriteDocker(t, "", ctrs)
			out := rvRun(t, cfg, fixedNow)
			d := rvObj(rvApp(t, out, "website")["declaration"])
			if d["status"] == "declared" || d["status"] == "refused" {
				t.Errorf("website's declaration was read from caddy's image: %v", d)
			}
			rvCheckNoDeclFields(t, d)
			rvNoNeedles(t, out, "published", rvDeclNeedles)
		})
	}
}
