package sources

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var recNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func goodEvidence() map[string]any {
	return map[string]any{
		"schema": "backbar.evidence/1", "id": "good-record", "subject": "A check ran.",
		"source":      map[string]any{"kind": "ci", "name": "kitgate", "version": nil},
		"observed_at": "2026-12-06T10:00:00Z",
		"scope":       map[string]any{"kind": "app", "name": "bookings", "environment": "ci", "traffic": "synthetic"},
		"release":     map[string]any{"component": "bookings", "version": nil, "commit": "abcdef1"},
		"outcome":     "pass", "method": "make ci",
		"freshness": map[string]any{"limit_seconds": 86400},
		"evidence":  []any{map[string]any{"label": "CI run", "url": "https://example.org/run/1"}},
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRecordRules(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"unknown field":       func(m map[string]any) { m["colour"] = "green" },
		"key in another case": func(m map[string]any) { m["Outcome"] = m["outcome"]; delete(m, "outcome") },
		"index as id":         func(m map[string]any) { m["id"] = "index" },
		"id with a slash":     func(m map[string]any) { m["id"] = "../x" },
		"future":              func(m map[string]any) { m["observed_at"] = "2026-12-08T10:00:00Z" },
		"not utc":             func(m map[string]any) { m["observed_at"] = "2026-12-06T10:00:00+11:00" },
		"javascript url": func(m map[string]any) {
			m["evidence"] = []any{map[string]any{"label": "x", "url": "javascript:alert(1)"}}
		},
		"url and withheld": func(m map[string]any) {
			m["evidence"] = []any{map[string]any{"label": "x", "url": "https://a.org", "withheld": "why"}}
		},
		"no evidence":            func(m map[string]any) { m["evidence"] = []any{} },
		"unknown without reason": func(m map[string]any) { m["outcome"] = "unknown" },
		"unknown with counts": func(m map[string]any) {
			m["outcome"], m["reason"] = "unknown", "the tool crashed early"
			m["counts"] = map[string]any{"pass": 0, "fail": 0, "error": 0, "not_checked": 0, "not_applicable": 0, "accepted_exception": 0}
		},
		"pass with failures": func(m map[string]any) {
			m["counts"] = map[string]any{"pass": 1, "fail": 1, "error": 0, "not_checked": 0, "not_applicable": 0, "accepted_exception": 0}
		},
		"fail without failures": func(m map[string]any) {
			m["outcome"] = "fail"
			m["counts"] = map[string]any{"pass": 1, "fail": 0, "error": 0, "not_checked": 0, "not_applicable": 0, "accepted_exception": 0}
		},
		"partial counts":  func(m map[string]any) { m["counts"] = map[string]any{"pass": 1} },
		"security no cat": func(m map[string]any) { m["topic"] = "security" },
		"drill wrong cat": func(m map[string]any) { m["topic"], m["category"] = "drill", "secrets" },
		"measured null": func(m map[string]any) {
			m["measures"] = []any{map[string]any{"name": "x", "label": "xx", "unit": "", "value": nil, "status": "measured"}}
		},
		"zero for a gap": func(m map[string]any) {
			m["measures"] = []any{map[string]any{"name": "x", "label": "xx", "unit": "", "value": 0, "status": "not measured", "reason": "nothing measured it"}}
		},
		"cost field":         func(m map[string]any) { m["amount"] = 3 },
		"freshness both":     func(m map[string]any) { m["freshness"] = map[string]any{"limit_seconds": 60, "historical": true} },
		"freshness too fast": func(m map[string]any) { m["freshness"] = map[string]any{"limit_seconds": 5} },
		"no release commit":  func(m map[string]any) { m["release"] = map[string]any{"component": "x", "version": nil} },
		"trailing data":      nil,
	}
	if _, err := parseRecord(encode(t, goodEvidence()), recNow); err != nil {
		t.Fatalf("good record refused: %v", err)
	}
	for name, mut := range cases {
		m := goodEvidence()
		var data []byte
		if mut == nil {
			data = append(encode(t, m), []byte(` {"id":"x"}`)...)
		} else {
			mut(m)
			data = encode(t, m)
		}
		if _, err := parseRecord(data, recNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCostRules(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"schema": "backbar.cost/1", "id": "cost-a", "period": "2026-12", "line": "vps", "ledger": "ordinary",
			"subject": "The server.", "status": "recorded", "amount": 4.5, "currency": "USD", "basis": "invoice",
			"observed_at": "2026-12-05T00:00:00Z", "source": map[string]any{"kind": "invoice", "name": "provider"},
			"method": "invoice", "evidence": []any{map[string]any{"label": "Invoice", "withheld": "account document"}},
			"freshness": map[string]any{"historical": true},
		}
	}
	if _, err := parseRecord(encode(t, base()), recNow); err != nil {
		t.Fatalf("good cost refused: %v", err)
	}
	gap := base()
	gap["status"], gap["amount"], gap["currency"], gap["basis"], gap["observed_at"], gap["reason"] =
		"not recorded", nil, nil, "not recorded", nil, "Not supplied yet."
	if _, err := parseRecord(encode(t, gap), recNow); err != nil {
		t.Fatalf("gap refused: %v", err)
	}
	bad := map[string]func(m map[string]any){
		"zero for a gap":   func(m map[string]any) { m["amount"] = 0 },
		"currency for gap": func(m map[string]any) { m["currency"] = "USD" },
		"no reason":        func(m map[string]any) { delete(m, "reason") },
		"no cost elsewhere": func(m map[string]any) {
			m["status"], m["amount"], m["currency"], m["basis"], m["observed_at"] = "recorded", 0, "USD", "no cost", "2026-12-05T00:00:00Z"
		},
		"negative": func(m map[string]any) {
			m["status"], m["amount"], m["currency"], m["basis"], m["observed_at"] = "recorded", -1, "USD", "invoice", "2026-12-05T00:00:00Z"
		},
		"evidence field": func(m map[string]any) { m["outcome"] = "pass" },
		"bad period":     func(m map[string]any) { m["period"] = "2026-13" },
	}
	for name, mut := range bad {
		m := gap
		c := map[string]any{}
		for k, v := range m {
			c[k] = v
		}
		mut(c)
		if _, err := parseRecord(encode(t, c), recNow); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCostBasisNeedsItsSource(t *testing.T) {
	mk := func(basis, kind string, ev map[string]any) map[string]any {
		return map[string]any{
			"schema": "backbar.cost/1", "id": "cost-b", "period": "2026-12", "line": "ci", "ledger": "ordinary",
			"subject": "Continuous integration.", "status": "recorded", "amount": 0, "currency": "USD", "basis": basis,
			"observed_at": "2026-12-05T00:00:00Z", "source": map[string]any{"kind": kind, "name": "a source"},
			"method": "read", "evidence": []any{ev},
			"freshness": map[string]any{"historical": true},
		}
	}
	page := map[string]any{"label": "Price page", "url": "https://example.org/pricing"}
	hidden := map[string]any{"label": "Ledger", "withheld": "kept privately"}
	for _, ok := range []map[string]any{
		mk("list-price", "price-list", page), mk("billing", "ledger", hidden), mk("billing", "provider-billing", hidden),
	} {
		if _, err := parseRecord(encode(t, ok), recNow); err != nil {
			t.Errorf("%v/%v refused: %v", ok["basis"], ok["source"], err)
		}
	}
	for _, bad := range []map[string]any{
		mk("invoice", "price-list", page), mk("invoice", "ledger", hidden), mk("usage", "price-list", page),
		mk("amortised", "price-list", page), mk("billing", "invoice", hidden), mk("list-price", "registrar", page),
		mk("list-price", "price-list", hidden), mk("list-price", "unknown-kind", page),
	} {
		if _, err := parseRecord(encode(t, bad), recNow); err == nil {
			t.Errorf("%v/%v accepted", bad["basis"], bad["source"])
		}
	}
}

func TestNoCostAndAmortised(t *testing.T) {
	mk := func(line, basis, kind string, amount float64) map[string]any {
		return map[string]any{
			"schema": "backbar.cost/1", "id": "cost-n", "period": "2026-12", "line": line, "ledger": "ordinary",
			"subject": "A line.", "status": "recorded", "amount": amount, "currency": "USD", "basis": basis,
			"observed_at": "2026-12-05T00:00:00Z", "source": map[string]any{"kind": kind, "name": "a source"},
			"method": "read", "evidence": []any{map[string]any{"label": "Page", "withheld": "an account page"}},
			"freshness": map[string]any{"historical": true},
		}
	}
	for _, ok := range []map[string]any{
		mk("backbar", "no cost", "licence", 0), mk("monitoring", "no cost", "none", 0),
		mk("vps", "amortised", "provider-billing", 1.41), mk("domain", "amortised", "registrar", 2.02),
	} {
		if _, err := parseRecord(encode(t, ok), recNow); err != nil {
			t.Errorf("%v/%v/%v refused: %v", ok["line"], ok["basis"], ok["source"], err)
		}
	}
	for _, bad := range []map[string]any{
		mk("vps", "no cost", "none", 0), mk("monitoring", "no cost", "licence", 0),
		mk("backbar", "no cost", "none", 0), mk("monitoring", "no cost", "none", 1),
	} {
		if _, err := parseRecord(encode(t, bad), recNow); err == nil {
			t.Errorf("%v/%v/%v accepted", bad["line"], bad["basis"], bad["source"])
		}
	}
}

func TestReadRecordsFolder(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, v any) {
		if err := os.WriteFile(filepath.Join(dir, name), encode(t, v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a := goodEvidence()
	write("a.json", a)
	write("dup1.json", map[string]any{"schema": "x"})
	d := goodEvidence()
	d["id"] = "dup"
	write("dup2.json", d)
	write("dup3.json", d)
	write("big.json", map[string]any{"pad": strings.Repeat("x", MaxRecordBytes)})
	os.Symlink(filepath.Join(dir, "a.json"), filepath.Join(dir, "link.json"))
	os.Mkdir(filepath.Join(dir, "sub.json"), 0o755)
	recs, refused, err := ReadRecords(dir, recNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].ID != "good-record" {
		t.Errorf("records = %v", recs)
	}
	// dup1 (bad schema), dup2 and dup3 (one id twice), big, the link and the folder.
	if refused != 6 {
		t.Errorf("refused = %d, want 6", refused)
	}
}
