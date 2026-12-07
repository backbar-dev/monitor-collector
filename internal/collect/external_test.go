package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

// The external folder adds the availability record to the operator's
// records; a missing folder (the fetcher has not run) is simply nothing.
func TestExternalAvailabilityRecordIsPublished(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.RecordsDir = td("evidence", "records")
	cfg.Sources.ExternalRecordsDir = filepath.Join(t.TempDir(), "absent")
	out := run(t, cfg, fixedNow)
	var idx snapshot.Records
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	if idx.Status != "collected" || len(idx.Records) != 2 || idx.Refused != 3 {
		t.Fatalf("absent external folder: %+v", idx)
	}

	ext := t.TempDir()
	rec := map[string]any{
		"schema": "backbar.evidence/1", "id": "external.availability.2026-12-07", "subject": "The club's public pages, checked from outside.",
		"topic":       "availability",
		"source":      map[string]any{"kind": "external", "name": "an independent availability checker", "version": nil},
		"observed_at": fixedNow.Add(-5 * 60e9).UTC().Format("2006-01-02T15:04:05Z"),
		"scope":       map[string]any{"kind": "server", "name": "the club's server", "environment": "production", "traffic": "synthetic"},
		"release":     map[string]any{"component": "backbar-run-server", "version": nil, "commit": nil},
		"outcome":     "pass", "method": "Checked from outside the server.",
		"freshness": map[string]any{"limit_seconds": 900},
		"evidence":  []any{map[string]any{"label": "The checker's history", "withheld": "The checker is not named."}},
	}
	b, _ := json.Marshal(rec)
	os.WriteFile(filepath.Join(ext, "availability.json"), b, 0o644)
	os.WriteFile(filepath.Join(ext, "stray.json"), b, 0o644)
	cfg = fixtureConfig(t)
	cfg.Sources.RecordsDir = td("evidence", "records")
	cfg.Sources.ExternalRecordsDir = ext
	out = run(t, cfg, fixedNow)
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	found := false
	for _, r := range idx.Records {
		found = found || (r.ID == "external.availability.2026-12-07" && r.Topic == "availability")
	}
	if !found || idx.Refused != 4 {
		t.Fatalf("external record: %+v", idx)
	}
	if _, err := os.Stat(filepath.Join(out, "records", "external.availability.2026-12-07.json")); err != nil {
		t.Error("the availability record was not published")
	}
}

// An external folder that exists but cannot be read is counted as refused,
// so the availability record's absence is never silent.
func TestUnreadableExternalFolderIsCounted(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any folder")
	}
	cfg := fixtureConfig(t)
	ext := t.TempDir()
	os.Chmod(ext, 0)
	defer os.Chmod(ext, 0o755)
	cfg.Sources.ExternalRecordsDir = ext
	out := run(t, cfg, fixedNow)
	var idx snapshot.Records
	readJSON(t, filepath.Join(out, "records", "index.json"), &idx)
	if idx.Refused != 1 {
		t.Fatalf("unreadable external folder: %+v", idx)
	}
}
