package collect

// Reviewer tests for C15 evidence records: records/index.json and
// records/<id>.json from sources.records_dir.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReviewerRecordsAcceptAndRefuse(t *testing.T) {
	cfg := fixtureConfig(t)
	dir := t.TempDir()
	outside := t.TempDir()
	cfg.Sources.RecordsDir = dir
	now := fixedNow

	// Records that must be published.
	good := map[string]map[string]any{}
	good["host-scan.2026-12-06"] = rvEvidenceRecord("host-scan.2026-12-06")
	nc := rvEvidenceRecord("drill.not-checked")
	nc["outcome"], nc["observed_at"], nc["reason"] = "not_checked", nil, "The drill box was not available this week."
	delete(nc, "counts")
	nc["evidence"] = []any{map[string]any{"label": "Drill log", "withheld": "The drill log is kept by the operator."}}
	nc["topic"] = "drill"
	delete(nc, "category")
	good["drill.not-checked"] = nc
	ms := rvEvidenceRecord("restore.timed")
	ms["topic"], ms["category"] = "drill", "recovery"
	ms["measures"] = []any{
		map[string]any{"name": "restore_seconds", "label": "Restore time", "unit": "s", "value": 412, "status": "measured"},
		map[string]any{"name": "rto_seconds", "label": "Recovery time", "unit": "s", "value": nil, "status": "not measured",
			"reason": "The drill did not time this step."},
	}
	good["restore.timed"] = ms
	soon := rvEvidenceRecord("observed.two-minutes-ahead")
	soon["observed_at"] = now.Add(2 * time.Minute).Format(time.RFC3339)
	good["observed.two-minutes-ahead"] = soon
	good["cost.vps-2026-11"] = rvCostRecord("cost.vps-2026-11")
	free := rvCostRecord("cost.domain-2026-11")
	free["amount"], free["line"], free["basis"] = 0, "domain", "invoice"
	good["cost.domain-2026-11"] = free // a recorded zero is a real zero
	notRec := rvCostRecord("cost.email-2026-11")
	notRec["status"], notRec["amount"], notRec["currency"], notRec["basis"] = "not recorded", nil, nil, "not recorded"
	notRec["reason"] = "The mail provider's invoice has not arrived."
	good["cost.email-2026-11"] = notRec
	for id, r := range good {
		rvWriteRecord(t, dir, id+".json", r)
	}

	// Records that must be refused, each alone. Every refused id starts with
	// "refused-" so that the test can tell that none is ever named.
	refused := 0
	bad := func(name string, rec any) {
		rvWriteRecord(t, dir, name, rec)
		refused++
	}
	ev := func(id string, mod func(r map[string]any)) map[string]any {
		r := rvEvidenceRecord(id)
		mod(r)
		return r
	}
	cost := func(id string, mod func(r map[string]any)) map[string]any {
		r := rvCostRecord(id)
		mod(r)
		return r
	}
	bad("unknown-field.json", ev("refused-unknown-field", func(r map[string]any) { r["patient_name"] = "Harriet Okonkwo" }))
	bad("unknown-nested.json", ev("refused-unknown-nested", func(r map[string]any) {
		r["scope"].(map[string]any)["ward"] = "Ward Okonkwo"
	}))
	bad("unknown-with-counts.json", ev("refused-unknown-with-counts", func(r map[string]any) {
		r["outcome"], r["reason"] = "unknown", "The scan did not finish."
	}))
	bad("unknown-no-reason.json", ev("refused-unknown-no-reason", func(r map[string]any) {
		r["outcome"] = "unknown"
		delete(r, "counts")
	}))
	bad("pass-no-evidence.json", ev("refused-pass-no-evidence", func(r map[string]any) { r["evidence"] = []any{} }))
	bad("pass-bare-link.json", ev("refused-pass-bare-link", func(r map[string]any) {
		r["evidence"] = []any{map[string]any{"label": "Report"}}
	}))
	bad("pass-no-observed.json", ev("refused-pass-no-observed", func(r map[string]any) { r["observed_at"] = nil }))
	bad("pass-with-fail.json", ev("refused-pass-with-fail", func(r map[string]any) { r["counts"] = rvCounts(10, 1, 0) }))
	bad("pass-with-error.json", ev("refused-pass-with-error", func(r map[string]any) { r["counts"] = rvCounts(10, 0, 1) }))
	bad("fail-no-fails.json", ev("refused-fail-no-fails", func(r map[string]any) {
		r["outcome"], r["counts"] = "fail", rvCounts(10, 0, 0)
	}))
	bad("future.json", ev("refused-future", func(r map[string]any) {
		r["observed_at"] = now.Add(10 * time.Minute).Format(time.RFC3339)
	}))
	bad("measure-null-measured.json", ev("refused-measure-null-measured", func(r map[string]any) {
		r["measures"] = []any{map[string]any{"name": "x", "label": "X", "unit": "s", "value": nil, "status": "measured"}}
	}))
	bad("measure-value-unmeasured.json", ev("refused-measure-value-unmeasured", func(r map[string]any) {
		r["measures"] = []any{map[string]any{"name": "x", "label": "X", "unit": "s", "value": 0, "status": "not measured",
			"reason": "Not timed."}}
	}))
	bad("measure-null-no-reason.json", ev("refused-measure-null-no-reason", func(r map[string]any) {
		r["measures"] = []any{map[string]any{"name": "x", "label": "X", "unit": "s", "value": nil, "status": "not measured"}}
	}))
	bad("http-link.json", ev("refused-http-link", func(r map[string]any) {
		r["evidence"] = []any{map[string]any{"label": "Report", "url": "http://insecure.example.org/report"}}
	}))
	bad("script-link.json", ev("refused-script-link", func(r map[string]any) {
		r["evidence"] = []any{map[string]any{"label": "Report", "url": "javascript:alert(1)"}}
	}))
	bad("traversal-link.json", ev("refused-traversal-link", func(r map[string]any) {
		r["evidence"] = []any{map[string]any{"label": "Report", "url": "evidence/../../../etc/shadow"}}
	}))
	bad("email.json", ev("refused-email", func(r map[string]any) { r["subject"] = "Checked by jane.citizen@example.com today." }))
	bad("ip.json", ev("refused-ip", func(r map[string]any) { r["excerpt"] = "Connected to 192.0.2.77 and it answered." }))
	bad("host-path.json", ev("refused-host-path", func(r map[string]any) { r["method"] = "Read /var/lib/secret-store/state." }))
	bad("upper-id.json", ev("Refused-Upper-ID", func(r map[string]any) {}))
	bad("short-id.json", ev("ab", func(r map[string]any) {}))
	bad("slash-id.json", ev("refused/../../escape", func(r map[string]any) {}))
	bad("cost-zero-not-recorded.json", cost("refused-cost-zero-not-recorded", func(r map[string]any) {
		r["status"], r["amount"], r["currency"], r["reason"] = "not recorded", 0, nil, "No invoice yet."
	}))
	bad("cost-currency-not-recorded.json", cost("refused-cost-currency-not-recorded", func(r map[string]any) {
		r["status"], r["amount"], r["currency"], r["reason"] = "not recorded", nil, "USD", "No invoice yet."
	}))
	bad("cost-no-reason.json", cost("refused-cost-no-reason", func(r map[string]any) {
		r["status"], r["amount"], r["currency"] = "not recorded", nil, nil
	}))
	bad("cost-negative.json", cost("refused-cost-negative", func(r map[string]any) { r["amount"] = -1 }))
	bad("cost-currency.json", cost("refused-cost-currency", func(r map[string]any) { r["currency"] = "dollars" }))
	bad("cost-null-amount.json", cost("refused-cost-null-amount", func(r map[string]any) { r["amount"] = nil }))
	bad("cost-no-evidence.json", cost("refused-cost-no-evidence", func(r map[string]any) { r["evidence"] = []any{} }))
	bad("not-json.json", `{"schema":"backbar.evidence/1","id":"refused-not-json",`)
	bad("binary.json", []byte{0x00, 0xff, 0xfe, 0x7b, 0x22})
	bad("empty.json", "")
	bad("two-objects.json", rvJSONString(ev("refused-two-objects", func(r map[string]any) {}))+"\n"+
		rvJSONString(ev("refused-two-objects-b", func(r map[string]any) {})))
	big := ev("refused-oversized", func(r map[string]any) { r["method"] = strings.Repeat("m", 65<<10) })
	bad("oversized.json", big)
	// Two files with one id: both refused.
	bad("dup-a.json", ev("refused-duplicate-id", func(r map[string]any) {}))
	bad("dup-b.json", ev("refused-duplicate-id", func(r map[string]any) { r["subject"] = "The second copy." }))
	// A symbolic link and a hard link, each to a valid record outside the folder.
	target := rvWriteRecord(t, outside, "target.json", ev("refused-symlink-target", func(r map[string]any) {}))
	if err := os.Symlink(target, filepath.Join(dir, "linked.json")); err != nil {
		t.Fatal(err)
	}
	refused++
	hard := rvWriteRecord(t, outside, "hard.json", ev("refused-hardlink-target", func(r map[string]any) {}))
	if err := os.Link(hard, filepath.Join(dir, "hard.json")); err != nil {
		t.Fatal(err)
	}
	refused++
	// A symbolic link to a folder of records.
	os.MkdirAll(filepath.Join(outside, "more"), 0o755)
	rvWriteRecord(t, filepath.Join(outside, "more"), "x.json", ev("refused-via-dir-link", func(r map[string]any) {}))
	os.Symlink(filepath.Join(outside, "more"), filepath.Join(dir, "more.json"))
	refused++
	// A subfolder and a file without the .json suffix.
	os.MkdirAll(filepath.Join(dir, "sub.json"), 0o755)
	rvWriteRecord(t, filepath.Join(dir, "sub.json"), "inner.json", ev("refused-in-subfolder", func(r map[string]any) {}))
	refused++
	os.MkdirAll(filepath.Join(dir, "plain-sub"), 0o755)
	rvWriteRecord(t, filepath.Join(dir, "plain-sub"), "inner.json", ev("refused-in-plain-subfolder", func(r map[string]any) {}))
	refused++
	bad("notes.txt", ev("refused-not-json-name", func(r map[string]any) {}))
	bad("record.json.bak", ev("refused-bak-name", func(r map[string]any) {}))

	out := rvRun(t, cfg, now)
	idx := rvDoc(t, out, "records/index.json")
	if idx["status"] != "collected" || idx["kind"] != "evidence records" {
		t.Errorf("index: status %v, kind %v", idx["status"], idx["kind"])
	}
	ids := rvIndexIDs(t, out)
	for id := range good {
		e, ok := ids[id]
		if !ok {
			t.Errorf("the valid record %s is not published", id)
			continue
		}
		if p := rvStr(e["path"]); p != "records/"+id+".json" {
			t.Errorf("%s has the path %q", id, p)
		}
		rec := rvDoc(t, out, "records/"+id+".json")
		if rec["id"] != id {
			t.Errorf("records/%s.json holds the id %v", id, rec["id"])
		}
	}
	for id := range ids {
		if _, ok := good[id]; !ok {
			t.Errorf("the index lists %q, which should have been refused", id)
		}
	}
	if n, _ := rvNum(idx["refused"]); int(n) != refused {
		t.Errorf("refused = %v, want %d", idx["refused"], refused)
	}
	// A recorded zero is published as 0; a not-recorded amount stays null.
	if c := rvDoc(t, out, "records/cost.domain-2026-11.json"); c["amount"] != float64(0) {
		t.Errorf("a recorded zero cost: %v", c["amount"])
	}
	if c := rvDoc(t, out, "records/cost.email-2026-11.json"); c["amount"] != nil || c["currency"] != nil {
		t.Errorf("a cost not recorded: amount %v currency %v", c["amount"], c["currency"])
	}
	// Refused records are counted, never named, and nothing from them is
	// published, including what a link pointed at.
	rvNoNeedles(t, out, "published", []string{"refused-", "refused/", "Okonkwo", "insecure.example", "javascript",
		"etc/shadow", "secret-store", "Upper-ID", "dollars", "The second copy"})
	// Only records/index.json and one file per good record are under records/.
	entries, _ := os.ReadDir(filepath.Join(out, "records"))
	if len(entries) != len(good)+1 {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("records/ holds %v", names)
	}
}

func rvJSONString(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

func TestReviewerRecordsCapAt300(t *testing.T) {
	cfg := fixtureConfig(t)
	dir := t.TempDir()
	cfg.Sources.RecordsDir = dir
	for i := 0; i < 400; i++ {
		id := "bulk-record-" + itoa(1000+i)
		rvWriteRecord(t, dir, id+".json", rvEvidenceRecord(id))
	}
	out := rvRun(t, cfg, fixedNow)
	idx := rvDoc(t, out, "records/index.json")
	n := len(rvList(idx["records"]))
	ref, _ := rvNum(idx["refused"])
	if n > 300 {
		t.Errorf("%d records published from one folder; the limit is 300", n)
	}
	if n+int(ref) != 400 {
		t.Errorf("%d published and %v refused do not account for 400 files", n, ref)
	}
	entries, _ := os.ReadDir(filepath.Join(out, "records"))
	if len(entries) > 301 {
		t.Errorf("records/ holds %d files", len(entries))
	}
}

func TestReviewerRecordsMissingIsNotEmpty(t *testing.T) {
	t.Run("not configured", func(t *testing.T) {
		cfg := fixtureConfig(t)
		out := rvRun(t, cfg, fixedNow)
		idx := rvDoc(t, out, "records/index.json")
		if idx["status"] != "not configured" || len(rvList(idx["records"])) != 0 {
			t.Errorf("records without a folder: %v", idx)
		}
	})
	for name, mk := range map[string]func(t *testing.T) string{
		"absent folder": func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent") },
		"a file, not a folder": func(t *testing.T) string {
			return rvWriteRecord(t, t.TempDir(), "x.json", rvEvidenceRecord("not-a-folder"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Sources.RecordsDir = mk(t)
			out := rvRun(t, cfg, fixedNow)
			idx := rvDoc(t, out, "records/index.json")
			if idx["status"] != "unavailable" || len(rvList(idx["records"])) != 0 {
				t.Errorf("records from an unreadable folder: %v", idx)
			}
			rvNoNeedles(t, out, "published", []string{"absent", "not-a-folder", "/x.json"})
		})
	}
}

// A record removed or broken on the host is no longer published: the
// snapshot never shows a record that the folder no longer holds.
func TestReviewerRecordsRemovedAreNotKept(t *testing.T) {
	cfg := fixtureConfig(t)
	dir := t.TempDir()
	cfg.Sources.RecordsDir = dir
	rvWriteRecord(t, dir, "a.json", rvEvidenceRecord("kept-record"))
	p := rvWriteRecord(t, dir, "b.json", rvEvidenceRecord("removed-record"))
	q := rvWriteRecord(t, dir, "c.json", rvEvidenceRecord("broken-record"))
	out := rvRun(t, cfg, fixedNow)
	if len(rvIndexIDs(t, out)) != 3 {
		t.Fatalf("first run: %v", rvIndexIDs(t, out))
	}
	os.Remove(p)
	os.WriteFile(q, []byte(`{"schema":"backbar.evidence/1","id":"broken-record"`), 0o644)
	out = rvRun(t, cfg, fixedNow.Add(30*time.Second))
	ids := rvIndexIDs(t, out)
	if _, ok := ids["kept-record"]; !ok || len(ids) != 1 {
		t.Errorf("second run lists %v", ids)
	}
	for _, gone := range []string{"removed-record", "broken-record"} {
		if _, err := os.Stat(filepath.Join(out, "records", gone+".json")); err == nil {
			t.Errorf("records/%s.json is still published", gone)
		}
	}
}
