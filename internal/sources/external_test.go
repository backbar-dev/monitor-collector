package sources

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func availabilityRecord() map[string]any {
	return map[string]any{
		"schema": "backbar.evidence/1", "id": "external.availability.2026-12-07", "subject": "The club's public pages, checked from outside.",
		"topic":       "availability",
		"source":      map[string]any{"kind": "external", "name": "an independent availability checker", "version": nil},
		"observed_at": "2026-12-07T11:55:00Z",
		"scope":       map[string]any{"kind": "server", "name": "the club's server", "environment": "production", "traffic": "synthetic"},
		"release":     map[string]any{"component": "backbar-run-server", "version": nil, "commit": nil},
		"outcome":     "pass", "method": "Checked from outside the server.",
		"freshness": map[string]any{"limit_seconds": 900},
		"evidence":  []any{map[string]any{"label": "The checker's history", "withheld": "The checker is not named."}},
	}
}

func writeRec(t *testing.T, dir, name string, v any) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), encode(t, v), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestExternalFolderAcceptsOnlyTheAvailabilityRecord(t *testing.T) {
	dir := t.TempDir()
	writeRec(t, dir, "availability.json", availabilityRecord())
	got, refused, err := ReadExternalRecords(dir, recNow)
	if err != nil || len(got) != 1 || refused != 0 {
		t.Fatalf("good availability record: %d records, %d refused, %v", len(got), refused, err)
	}

	cases := map[string]func(m map[string]any){
		"another topic":    func(m map[string]any) { m["topic"] = "security"; m["category"] = "recovery" },
		"no topic":         func(m map[string]any) { delete(m, "topic") },
		"another source":   func(m map[string]any) { m["source"] = map[string]any{"kind": "ci", "name": "x", "version": nil} },
		"a cost":           nil,
		"an invalid claim": func(m map[string]any) { m["outcome"] = "brilliant" },
	}
	for name, mut := range cases {
		d := t.TempDir()
		var rec map[string]any
		if mut == nil {
			rec = map[string]any{
				"schema": "backbar.cost/1", "id": "cost-x", "period": "2026-12", "line": "vps", "ledger": "ordinary",
				"subject": "The server.", "status": "not recorded", "amount": nil, "currency": nil, "basis": "not recorded",
				"reason": "Not supplied yet.", "observed_at": nil, "source": map[string]any{"kind": "invoice", "name": "p"},
				"method": "m", "evidence": []any{map[string]any{"label": "x", "withheld": "not yet"}},
				"freshness": map[string]any{"historical": true},
			}
		} else {
			rec = availabilityRecord()
			mut(rec)
		}
		writeRec(t, d, "availability.json", rec)
		got, refused, err := ReadExternalRecords(d, recNow)
		if err != nil || len(got) != 0 || refused != 1 {
			t.Errorf("%s: %d records, %d refused, %v", name, len(got), refused, err)
		}
	}

	// Any other file in the folder is refused, whatever it holds.
	d := t.TempDir()
	writeRec(t, d, "security.json", availabilityRecord())
	writeRec(t, d, "availability.json.tmp", availabilityRecord())
	os.Mkdir(filepath.Join(d, "availability.json.d"), 0o755)
	got, refused, err = ReadExternalRecords(d, recNow)
	if err != nil || len(got) != 0 || refused != 3 {
		t.Errorf("other files: %d records, %d refused, %v", len(got), refused, err)
	}

	// A symbolic link or a hard link named availability.json is refused.
	d = t.TempDir()
	src := filepath.Join(t.TempDir(), "elsewhere.json")
	os.WriteFile(src, encode(t, availabilityRecord()), 0o644)
	os.Symlink(src, filepath.Join(d, "availability.json"))
	if got, refused, _ := ReadExternalRecords(d, recNow); len(got) != 0 || refused != 1 {
		t.Errorf("symlink: %d records, %d refused", len(got), refused)
	}
	d = t.TempDir()
	os.Link(src, filepath.Join(d, "availability.json"))
	if got, refused, _ := ReadExternalRecords(d, recNow); len(got) != 0 || refused != 1 {
		t.Errorf("hard link: %d records, %d refused", len(got), refused)
	}

	// The folder itself must be a folder, not a link to one.
	link := filepath.Join(t.TempDir(), "ext")
	os.Symlink(dir, link)
	if _, _, err := ReadExternalRecords(link, recNow); err == nil {
		t.Error("a linked folder was read")
	}
}

func TestMergeKeepsTheOperatorRecord(t *testing.T) {
	a := Record{ID: "external.availability.2026-12-07", Subject: "operator"}
	b := Record{ID: "external.availability.2026-12-07", Subject: "external"}
	c := Record{ID: "drill-1"}
	out, refused := MergeRecords([]Record{a, c}, []Record{b})
	if len(out) != 2 || refused != 1 || out[1].Subject != "operator" {
		t.Fatalf("merge: %+v, %d refused", out, refused)
	}
}

func TestExternalPrefixBelongsToTheExternalFolder(t *testing.T) {
	// An operator record may not use the external prefix.
	op := t.TempDir()
	r := availabilityRecord()
	r["source"] = map[string]any{"kind": "host", "name": "x", "version": nil}
	writeRec(t, op, "a.json", r)
	if got, refused, _ := ReadRecords(op, recNow); len(got) != 0 || refused != 1 {
		t.Errorf("operator record with the external prefix: %d records, %d refused", len(got), refused)
	}
	// An external record must use it, and may carry no category or supersedes.
	for name, mut := range map[string]func(m map[string]any){
		"no prefix":  func(m map[string]any) { m["id"] = "availability.2026-12-07" },
		"category":   func(m map[string]any) { m["category"] = "host-hardening" },
		"supersedes": func(m map[string]any) { m["supersedes"] = "host-scan.2026-12-06" },
	} {
		d := t.TempDir()
		r := availabilityRecord()
		mut(r)
		writeRec(t, d, "availability.json", r)
		if got, refused, _ := ReadExternalRecords(d, recNow); len(got) != 0 || refused != 1 {
			t.Errorf("%s: %d records, %d refused", name, len(got), refused)
		}
	}
}

// A named pipe at availability.json is refused without hanging.
func TestExternalFIFORefused(t *testing.T) {
	d := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(d, "availability.json"), 0o644); err != nil {
		t.Skip("no mkfifo")
	}
	if got, refused, _ := ReadExternalRecords(d, recNow); len(got) != 0 || refused != 1 {
		t.Errorf("fifo: %d records, %d refused", len(got), refused)
	}
}
