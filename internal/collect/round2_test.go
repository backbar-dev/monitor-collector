package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func r2Line(at time.Time, host string) string {
	b, _ := json.Marshal(map[string]any{"ts": float64(at.UnixNano()) / 1e9, "request": map[string]any{"host": host,
		"remote_ip": "203.0.113.9", "uri": "/private/r2"}, "status": 200, "duration": 0.004})
	return string(b) + "\n"
}

func r2Traffic(t *testing.T) (cfgDir string, log string, runTr func(now time.Time) map[string]any) {
	cfg := fixtureConfig(t)
	for i := range cfg.Apps {
		cfg.Apps[i].Hosts = []string{cfg.Apps[i].Name + ".example.test"}
	}
	cfg.Traffic.LowVolumeThreshold = 10
	log = filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(log, nil, 0o644)
	cfg.Sources.CaddyAccessLog = log
	return cfg.OutDir, log, func(now time.Time) map[string]any {
		out := run(t, cfg, now)
		var tr map[string]any
		readJSON(t, filepath.Join(out, "traffic.json"), &tr)
		return tr
	}
}

func r2Append(log, text string) {
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(text)
	f.Close()
}

// every number published anywhere in traffic.json, by path
func r2Numbers(v any, at string, out map[string]float64) {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			r2Numbers(c, at+"."+k, out)
		}
	case []any:
		for i, c := range x {
			r2Numbers(c, fmt.Sprintf("%s[%d]", at, i), out)
		}
	case float64:
		out[at] = x
	}
}

// Monitor busy (50 an hour) and bookings quiet (1 request) in one hour, then
// in the next hour bookings alone with 1 request: no published figure in
// either snapshot, and no difference between consecutive snapshots of a
// request count, is below the threshold unless it is zero.
func TestRound2NoCountBelowThresholdByDifferencing(t *testing.T) {
	base := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	_, log, run := r2Traffic(t)
	var b strings.Builder
	for i := 0; i < 50; i++ {
		b.WriteString(r2Line(base.Add(time.Duration(i)*time.Minute), "monitor.example.test"))
	}
	b.WriteString(r2Line(base.Add(30*time.Minute), "bookings.example.test"))
	r2Append(log, b.String())
	var prev map[string]float64
	for step := 0; step < 4; step++ {
		now := base.Add(time.Hour + 2*time.Minute + time.Duration(step)*20*time.Minute)
		if step == 2 {
			r2Append(log, r2Line(base.Add(time.Hour+5*time.Minute), "bookings.example.test"))
		}
		tr := run(now)
		nums := map[string]float64{}
		r2Numbers(tr, "", nums)
		for k, v := range nums {
			isCount := strings.Contains(k, ".requests.value") || strings.Contains(k, ".series.")
			if isCount && strings.HasSuffix(k, "]") && strings.Contains(k, "][0]") {
				continue // a series time
			}
			if isCount && v > 0 && v < 10 {
				t.Errorf("step %d: %s = %v is below the threshold", step, k, v)
			}
			if p, ok := prev[k]; ok && isCount && !strings.Contains(k, "][0]") {
				if d := v - p; d != 0 && d > -10 && d < 10 {
					t.Errorf("step %d: %s changed by %v between snapshots", step, k, d)
				}
			}
		}
		raw, _ := json.Marshal(tr)
		if strings.Contains(string(raw), `"bookings"`) {
			t.Errorf("step %d: the quiet app is named", step)
		}
		prev = nums
	}
}

// Nothing of the incomplete hour is published, per app or in total.
func TestRound2IncompleteHourNotPublished(t *testing.T) {
	base := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	_, log, run := r2Traffic(t)
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString(r2Line(base.Add(time.Duration(i)*time.Minute), "monitor.example.test"))
	}
	r2Append(log, b.String())
	tr := run(base.Add(50 * time.Minute))
	if tr["status"] == "measured" {
		t.Errorf("an incomplete hour is published: %v", tr["status"])
	}
	tr = run(base.Add(time.Hour + 30*time.Second)) // ended, but not yet settled
	if tr["status"] == "measured" {
		t.Error("an hour is published before it has settled")
	}
	tr = run(base.Add(time.Hour + 2*time.Minute))
	if tr["status"] != "measured" {
		t.Fatalf("a complete, settled hour is not published: %v %v", tr["status"], tr["reason"])
	}
	w := tr["windows"].([]any)[0].(map[string]any)
	if w["name"] != "1h" || w["to"] != "2026-12-06T10:00:00Z" {
		t.Errorf("1h window = %v to %v", w["name"], w["to"])
	}
}

// Interventions: an ID is a keyed hash of the line, so rotation, truncation
// and a partial first line never list one twice or lose one, and a ledger
// over 4 MiB is read from its last 4 MiB.
func TestRound2InterventionsLedger(t *testing.T) {
	cfg := fixtureConfig(t)
	ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
	cfg.Sources.Interventions = ledger
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	line := func(at time.Time, kind string) string {
		b, _ := json.Marshal(map[string]any{"time": at.Format(time.RFC3339), "kind": kind, "by": "Someone Private",
			"detail": "a detail", "boot_id": "b00700"})
		return string(b) + "\n"
	}
	l1, l2 := line(now.Add(-3*time.Hour), "deploy-by-hand"), line(now.Add(-2*time.Hour), "host-apply-retry")
	os.WriteFile(ledger, []byte(l1+l2), 0o640)
	events := func(out string) map[string]string {
		var tl map[string]any
		readJSON(t, filepath.Join(out, "timeline.json"), &tl)
		ids := map[string]string{}
		for _, e := range tl["events"].([]any) {
			m := e.(map[string]any)
			if m["kind"] == "intervention" {
				ids[m["id"].(string)] = m["detail"].(string)
			}
		}
		return ids
	}
	first := events(run(t, cfg, now))
	if len(first) != 2 {
		t.Fatalf("interventions = %v", first)
	}
	// Rotation: the old ledger moves away, a new one starts with a new line.
	os.Rename(ledger, ledger+".1")
	l3 := line(now.Add(-time.Hour), "site-play")
	os.WriteFile(ledger, []byte(l3), 0o640)
	second := events(run(t, cfg, now.Add(time.Minute)))
	if len(second) != 3 {
		t.Errorf("after rotation = %v, want the two kept and one new", second)
	}
	for id := range first {
		if _, ok := second[id]; !ok {
			t.Errorf("rotation changed the ID %s", id)
		}
	}
	// Truncation, then the same lines written back in another order.
	os.WriteFile(ledger, []byte(l3+l1), 0o640)
	if got := events(run(t, cfg, now.Add(2*time.Minute))); len(got) != 3 {
		t.Errorf("after rewriting = %v", got)
	}
	// Over 4 MiB: only the last 4 MiB is read, from a whole line.
	var big strings.Builder
	old := line(now.Add(-5*time.Hour), "unclean-boot")
	big.WriteString(old)
	for big.Len() < 4<<20+1000 {
		big.WriteString(`{"time":"x","kind":"padding","by":"` + strings.Repeat("p", 200) + `"}` + "\n")
	}
	l4 := line(now.Add(-30*time.Minute), "deploy-by-hand")
	big.WriteString(l4)
	os.WriteFile(ledger, []byte(big.String()), 0o640)
	out := run(t, cfg, now.Add(3*time.Minute))
	got := events(out)
	if len(got) != 4 {
		t.Errorf("over 4 MiB: %d interventions, want the 3 kept and the newest", len(got))
	}
	var tl map[string]any
	readJSON(t, filepath.Join(out, "timeline.json"), &tl)
	for _, s := range tl["sources"].([]any) {
		m := s.(map[string]any)
		if m["name"] == "interventions" && (m["status"] != "collected" || !strings.Contains(fmt.Sprint(m["reason"]), "older than the last 4 MiB")) {
			t.Errorf("interventions source = %v", m)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(out, "timeline.json"))
	if strings.Contains(string(raw), "Someone Private") || strings.Contains(string(raw), "b00700") {
		t.Error("the person or boot ID is published")
	}
}

// A stopped main container reads "not running" with when it stopped, never
// "refused"; a running container with a bad label is still refused.
func TestRound2StoppedMainContainer(t *testing.T) {
	cfg := fixtureConfig(t)
	root := t.TempDir()
	cfg.Sources.DockerRoot = root
	write := func(id string, running bool, decl string) {
		d := filepath.Join(root, "containers", id)
		os.MkdirAll(d, 0o755)
		meta := map[string]any{"Image": "sha256:" + strings.Repeat("a", 64),
			"State":  map[string]any{"Running": running, "StartedAt": "2026-12-05T09:00:00Z", "FinishedAt": "2026-12-06T08:30:00.5Z"},
			"Config": map[string]any{"Labels": map[string]string{"com.docker.compose.project": "deploy", "com.docker.compose.service": "monitor", "org.vps-app-kit.declaration": decl}}}
		b, _ := json.Marshal(meta)
		os.WriteFile(filepath.Join(d, "config.v2.json"), b, 0o644)
		os.WriteFile(filepath.Join(d, "hostconfig.json"), []byte(`{"Memory":0}`), 0o644)
	}
	bad := `{"schema":1,"name":"monitor","data_class":"none","outbound":["192.0.2.1"]}`
	write(strings.Repeat("1", 64), false, bad)
	out := run(t, cfg, fixedNow)
	app := appOf(t, out, "monitor")
	d := app["declaration"].(map[string]any)
	if d["status"] != "not running" || app["last_seen"] != "2026-12-06T08:30:00Z" || app["started_at"] != nil {
		t.Errorf("stopped: declaration %v, last_seen %v, started_at %v", d, app["last_seen"], app["started_at"])
	}
	os.RemoveAll(filepath.Join(root, "containers"))
	write(strings.Repeat("2", 64), true, bad)
	app = appOf(t, run(t, cfg, fixedNow.Add(time.Minute)), "monitor")
	if app["declaration"].(map[string]any)["status"] != "refused" || app["last_seen"] != nil {
		t.Errorf("running with a bad label: %v", app)
	}
}

func appOf(t *testing.T, out, name string) map[string]any {
	t.Helper()
	var s map[string]any
	readJSON(t, filepath.Join(out, "services.json"), &s)
	for _, a := range s["apps"].([]any) {
		if a.(map[string]any)["name"] == name {
			return a.(map[string]any)
		}
	}
	t.Fatalf("no app %s", name)
	return nil
}
