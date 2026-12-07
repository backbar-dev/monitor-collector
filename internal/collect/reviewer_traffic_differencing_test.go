package collect

// Reviewer tests for a gap in the C18 design, kept apart so that the lead
// can decide on them: the threshold hides a quiet app's row and a small
// `other`, but `total` and summary.json are published in full, so
// total - sum(listed apps) gives back the hidden count, and total's p99 or
// error share can give back the hidden request's latency or failure.
//
// The rule tested: a published figure must be the same whether the hidden
// group held 0 requests or 1. Two runs that differ only by one visitor's
// single request to a quiet app must publish identical totals, series and
// summary figures. One way to pass is to compute total (and summary.json)
// over the listed apps plus `other` only when `other` itself is published,
// and otherwise over the listed apps alone, saying so in the method.

import (
	"encoding/json"
	"testing"
	"time"
)

func rvPublishedTotals(t *testing.T, withQuietVisitor bool) (map[string]string, map[string]string) {
	t.Helper()
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 50, "monitor.example.org", 200, 0.003))
	if withQuietVisitor {
		rvAppend(t, log, rvCaddyLine(rvBusy.Add(90*time.Second), "bookings.example.org", 500, 9.5))
	}
	out := rvRun(t, cfg, fixedNow)
	tr := rvDoc(t, out, "traffic.json")
	figures := map[string]string{}
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for _, wv := range rvList(tr["windows"]) {
		w := rvObj(wv)
		wn := rvStr(w["name"])
		for _, part := range []string{"total", "other"} {
			row := rvObj(w[part])
			for _, k := range []string{"requests", "rate_per_minute", "error_share", "client_error_share", "p50_ms", "p95_ms", "p99_ms"} {
				m := rvObj(row[k])
				figures[wn+" "+part+" "+k] = enc([]any{m["value"], m["status"]})
			}
		}
		for key := range rvObj(w["series"]) {
			figures[wn+" series "+key] = enc(rvObj(w["series"])[key])
		}
	}
	sum := rvDoc(t, out, "summary.json")
	summary := map[string]string{}
	for _, k := range []string{"request_rate", "latency_p95_ms", "error_share"} {
		m := rvObj(sum[k])
		summary[k] = enc([]any{m["value"], m["status"]})
	}
	return figures, summary
}

func TestReviewerTrafficTotalsDoNotRevealHiddenRequests(t *testing.T) {
	without, sumWithout := rvPublishedTotals(t, false)
	with, sumWith := rvPublishedTotals(t, true)
	for k, v := range without {
		if with[k] != v {
			t.Errorf("%s: %s without the quiet visitor, %s with them", k, v, with[k])
		}
	}
	for k := range with {
		if _, ok := without[k]; !ok {
			t.Errorf("%s is published only when the quiet visitor came", k)
		}
	}
	for k, v := range sumWithout {
		if sumWith[k] != v {
			t.Errorf("summary %s: %s without the quiet visitor, %s with them", k, v, sumWith[k])
		}
	}
}
