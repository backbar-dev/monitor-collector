package collect

// Reviewer tests for #6, external_records_dir: a folder written by a
// separate, network-reaching job (Machine's availability-fetch) from a
// third party's data. Nothing in it may displace, hide or reclassify an
// operator record, whatever the third party or a compromised fetcher writes.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rvExternalRecord(id string) map[string]any {
	r := rvEvidenceRecord(id)
	r["topic"] = "availability"
	delete(r, "category")
	r["source"] = map[string]any{"kind": "external", "name": "independent availability checker", "version": nil}
	r["subject"] = "The site answered the independent checker."
	return r
}

func TestReviewerExternalCannotDisplaceOperatorRecords(t *testing.T) {
	op := "host-scan.2026-12-06"
	cases := map[string]func(r map[string]any){
		// The external record takes an operator record's ID: only the
		// external one may be refused; the operator's stays published.
		"same ID": func(r map[string]any) { r["id"] = op },
		// Monitor marks any record another one supersedes as superseded,
		// whatever its topic; an external record must not do that.
		"supersedes an operator record": func(r map[string]any) { r["supersedes"] = op },
		// A security category on an availability record.
		"a security category": func(r map[string]any) { r["category"] = "host-hardening" },
	}
	// Each case must be refused for its own reason, not only for a missing
	// prefix, so the record is otherwise valid; check that first.
	t.Run("the valid external record is published", func(t *testing.T) {
		cfg := fixtureConfig(t)
		extDir := t.TempDir()
		cfg.Sources.ExternalRecordsDir = extDir
		rvWriteRecord(t, extDir, "availability.json", rvExternalRecord("external.availability"))
		out := rvRun(t, cfg, fixedNow)
		if _, ok := rvIndexIDs(t, out)["external.availability"]; !ok {
			t.Fatalf("a valid external record is not published: %v", rvIndexIDs(t, out))
		}
	})
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			opDir, extDir := t.TempDir(), t.TempDir()
			cfg.Sources.RecordsDir, cfg.Sources.ExternalRecordsDir = opDir, extDir
			rvWriteRecord(t, opDir, op+".json", rvEvidenceRecord(op))
			ext := rvExternalRecord("external.availability")
			mod(ext)
			rvWriteRecord(t, extDir, "availability.json", ext)
			out := rvRun(t, cfg, fixedNow)
			ids := rvIndexIDs(t, out)
			if e, ok := ids[op]; !ok || e["topic"] != "security" {
				t.Fatalf("the operator record is displaced: %v", ids)
			}
			rec := rvDoc(t, out, "records/"+op+".json")
			if rec["subject"] != rvEvidenceRecord(op)["subject"] {
				t.Errorf("the operator record is replaced by the external one: %v", rec["subject"])
			}
			for id, e := range ids {
				if id == op {
					continue
				}
				if c, _ := e["category"].(string); c != "" {
					t.Errorf("an external record carries the category %q", c)
				}
				r := rvDoc(t, out, "records/"+id+".json")
				if r["supersedes"] != nil {
					t.Errorf("an external record is published with supersedes %v", r["supersedes"])
				}
			}
		})
	}
}

// A FIFO or a link named availability.json is refused without hanging.
func TestReviewerExternalNonRegularRefused(t *testing.T) {
	cfg := fixtureConfig(t)
	extDir := t.TempDir()
	cfg.Sources.ExternalRecordsDir = extDir
	target := rvWriteRecord(t, t.TempDir(), "target.json", rvExternalRecord("external.via-link"))
	if err := os.Symlink(target, filepath.Join(extDir, "availability.json")); err != nil {
		t.Fatal(err)
	}
	out := rvRun(t, cfg, fixedNow)
	if ids := rvIndexIDs(t, out); len(ids) != 0 {
		t.Errorf("a linked availability.json was read: %v", ids)
	}
	data, _ := os.ReadFile(filepath.Join(out, "records", "index.json"))
	if strings.Contains(string(data), "via-link") {
		t.Errorf("the linked record is named")
	}
}

// An operator record cannot take the external prefix, so the two folders
// can never share an ID and the external record is never displaced by a
// copy in the operator folder either.
func TestReviewerOperatorRecordCannotTakeTheExternalPrefix(t *testing.T) {
	cfg := fixtureConfig(t)
	opDir, extDir := t.TempDir(), t.TempDir()
	cfg.Sources.RecordsDir, cfg.Sources.ExternalRecordsDir = opDir, extDir
	fake := rvEvidenceRecord("external.availability")
	fake["subject"] = "An operator copy of the external record."
	rvWriteRecord(t, opDir, "fake.json", fake)
	rvWriteRecord(t, extDir, "availability.json", rvExternalRecord("external.availability"))
	out := rvRun(t, cfg, fixedNow)
	if _, ok := rvIndexIDs(t, out)["external.availability"]; !ok {
		t.Fatalf("the external record is displaced: %v", rvIndexIDs(t, out))
	}
	if r := rvDoc(t, out, "records/external.availability.json"); r["subject"] != rvExternalRecord("x")["subject"] {
		t.Errorf("the operator's copy is published in the external record's place: %v", r["subject"])
	}
}
