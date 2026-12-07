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
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			opDir, extDir := t.TempDir(), t.TempDir()
			cfg.Sources.RecordsDir, cfg.Sources.ExternalRecordsDir = opDir, extDir
			rvWriteRecord(t, opDir, op+".json", rvEvidenceRecord(op))
			ext := rvExternalRecord("availability.checker")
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
	target := rvWriteRecord(t, t.TempDir(), "target.json", rvExternalRecord("availability.via-link"))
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
