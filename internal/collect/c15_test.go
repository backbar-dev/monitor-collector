package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

func appByName(t *testing.T, s snapshot.Services, name string) snapshot.App {
	t.Helper()
	for _, a := range s.Apps {
		if a.Name == name {
			return a
		}
	}
	t.Fatalf("no app %s", name)
	return snapshot.App{}
}

func TestAppDeclarationLimitsAndVersion(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Publish.ReleaseIDs = true
	out := run(t, cfg, fixedNow)
	var s snapshot.Services
	readJSON(t, filepath.Join(out, "services.json"), &s)

	m := appByName(t, s, "monitor")
	if m.Version.Status != "published" || m.Version.Revision == nil || *m.Version.Revision != "0123456789ab" ||
		m.Version.Image == nil || *m.Version.Image != "sha256:5f5f5f5f5f5f" {
		t.Errorf("version = %+v", m.Version)
	}
	if m.StartedAt == nil || *m.StartedAt != "2026-12-06T09:15:02Z" {
		t.Errorf("started_at = %v", m.StartedAt)
	}
	l := m.Limits
	if l.MemoryMiB.Value == nil || *l.MemoryMiB.Value != 256 || l.Pids.Value == nil || *l.Pids.Value != 128 {
		t.Errorf("limits = %+v", l)
	}
	if !*l.ReadOnlyRoot || !*l.NoNewPrivileges || !*l.AllCapabilitiesDropped {
		t.Errorf("flags = %+v", l)
	}
	d := m.Declaration
	if d.Status != "declared" || d.DataClass != "none" || len(d.Outbound) != 1 || d.Outbound[0] != "api.outside-service.test" ||
		!*d.SMTP || *d.Roles != 1 || *d.MemberGroups != 1 || *d.PublicPaths != 2 || *d.Webhooks != 0 {
		t.Errorf("declaration = %+v", d)
	}

	// The website's caddy container sets no memory or process limit: the
	// limit is "not set", never a zero, and it has no declaration.
	w := appByName(t, s, "website")
	if w.Limits.MemoryMiB.Status != "not set" || w.Limits.MemoryMiB.Value != nil || w.Limits.Pids.Status != "not set" {
		t.Errorf("website limits = %+v", w.Limits)
	}
	if w.Declaration.Status != "not declared" || w.Declaration.DataClass != "" || w.Declaration.Roles != nil {
		t.Errorf("website declaration = %+v", w.Declaration)
	}
	if w.Version.Status != "unknown" || w.Version.Revision != nil {
		t.Errorf("website version = %+v", w.Version)
	}

	// The gateway's container has no hostconfig.json: its limits are
	// unavailable and its flags unknown.
	g := appByName(t, s, "gateway")
	if g.Limits.MemoryMiB.Status != "unavailable" || g.Limits.ReadOnlyRoot != nil || g.StartedAt != nil {
		t.Errorf("gateway = %+v", g)
	}
	// Bookings has no container at all.
	b := appByName(t, s, "bookings")
	if b.Version.Status != "unknown" || b.Limits.MemoryMiB.Value != nil || b.Declaration.Status != "not declared" {
		t.Errorf("bookings = %+v", b)
	}

	raw, _ := os.ReadFile(filepath.Join(out, "services.json"))
	for _, f := range append(forbidden, "club-staff", "smtp.mail-relay.test", "landing page", "/healthz", "HostIp", "Binds") {
		if strings.Contains(string(raw), f) {
			t.Errorf("services.json contains %q", f)
		}
	}
}

func TestVersionWithheldUnlessPublished(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Publish.ReleaseIDs = false
	out := run(t, cfg, fixedNow)
	var s snapshot.Services
	readJSON(t, filepath.Join(out, "services.json"), &s)
	m := appByName(t, s, "monitor")
	if m.Version.Status != "withheld" || m.Version.Revision != nil || m.Version.Image != nil {
		t.Errorf("version = %+v", m.Version)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "services.json"))
	if strings.Contains(string(raw), "0123456789ab") || strings.Contains(string(raw), "5f5f5f") {
		t.Error("a withheld release identifier was published")
	}
}

func TestRecordsPublishedAndRefused(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.RecordsDir = td("evidence", "records")
	out := run(t, cfg, fixedNow)
	var idx snapshot.Records
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	if idx.Kind != "evidence records" || idx.Status != "collected" {
		t.Fatalf("index = %+v", idx)
	}
	ids := map[string]snapshot.RecordRef{}
	for _, r := range idx.Records {
		ids[r.ID] = r
	}
	if len(ids) != 2 || ids["fixture-drill-2026-12-05"].Topic != "drill" || ids["fixture-cost-vps"].Topic != "cost" ||
		ids["fixture-cost-vps"].Outcome != "not recorded" {
		t.Errorf("records = %+v", idx.Records)
	}
	// The leaking record, the zero standing in for a gap and the text file
	// are refused, counted and never named.
	if idx.Refused != 3 {
		t.Errorf("refused = %d, want 3", idx.Refused)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "records", "index.json"))
	if strings.Contains(string(raw), "fixture-leaks") || strings.Contains(string(raw), "zero-for-a-gap") {
		t.Error("a refused record is named")
	}
	if _, err := os.Stat(filepath.Join(out, "records", "fixture-leaks-an-address.json")); err == nil {
		t.Error("the leaking record was published")
	}
	// A cost line not recorded keeps its null amount and currency.
	var cost map[string]any
	readJSON(t, filepath.Join(out, "records", "fixture-cost-vps.json"), &cost)
	if v, ok := cost["amount"]; !ok || v != nil {
		t.Errorf("amount = %v, %v", v, ok)
	}
	if v, ok := cost["currency"]; !ok || v != nil {
		t.Errorf("currency = %v, %v", v, ok)
	}
	// A null measure stays null.
	var drill map[string]any
	readJSON(t, filepath.Join(out, "records", "fixture-drill-2026-12-05.json"), &drill)
	m := drill["measures"].([]any)[0].(map[string]any)
	if v, ok := m["value"]; !ok || v != nil || m["status"] != "not measured" {
		t.Errorf("measure = %v", m)
	}
}

func TestNoRecordsFolderSaysNotConfigured(t *testing.T) {
	cfg := fixtureConfig(t)
	out := run(t, cfg, fixedNow)
	var idx snapshot.Records
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	if idx.Status != "not configured" || len(idx.Records) != 0 {
		t.Errorf("index = %+v", idx)
	}
}

func TestRecordsFolderMissingIsUnavailable(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.RecordsDir = filepath.Join(t.TempDir(), "absent")
	out := run(t, cfg, fixedNow)
	var idx snapshot.Records
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	if idx.Status != "unavailable" || len(idx.Records) != 0 {
		t.Errorf("index = %+v", idx)
	}
	raw, _ := json.Marshal(idx)
	if strings.Contains(string(raw), "absent") {
		t.Error("the folder's path was published")
	}
}

// A record that fits its limit on disk but not once encoded (Go escapes
// <, > and & to six bytes each) is refused alone, never published over
// the limit Monitor enforces.
func TestRecordOverLimitOnceEncodedIsRefused(t *testing.T) {
	cfg := fixtureConfig(t)
	dir := t.TempDir()
	cfg.Sources.RecordsDir = dir
	rec := map[string]any{"schema": "backbar.evidence/1", "id": "grows-when-encoded", "subject": "A check ran.",
		"source": map[string]any{"kind": "ci", "name": "x"}, "observed_at": "2026-12-06T10:00:00Z",
		"scope":   map[string]any{"kind": "app", "name": "x", "environment": "ci"},
		"release": map[string]any{"component": "x", "version": nil, "commit": nil}, "outcome": "pass",
		"method": "m.", "freshness": map[string]any{"historical": true},
		"evidence": []any{map[string]any{"label": "x", "withheld": "a test"}},
		"excerpt":  strings.Repeat("<", 2000)}
	rec["excerpt"] = strings.Repeat("<>&", 600)
	data, _ := json.Marshal(rec)
	// Pad the method so the file is just under the limit on disk.
	rec["method"] = strings.Repeat("m", 64<<10-len(data)+5*1800-100)
	data, _ = json.Marshal(rec)
	// Write <, > and & raw, as a person's editor would.
	raw := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(data))
	if len(raw) > 64<<10 {
		t.Fatalf("fixture is %d bytes", len(raw))
	}
	os.WriteFile(filepath.Join(dir, "a.json"), []byte(raw), 0o644)
	out := run(t, cfg, fixedNow)
	var idx snapshot.Records
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	if len(idx.Records) != 0 || idx.Refused != 1 {
		t.Errorf("index = %+v", idx)
	}
}
