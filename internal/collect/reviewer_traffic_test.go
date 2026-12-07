package collect

// Reviewer tests for C18 as amended by round 2 (design/round2.md, section
// 1): the base cell is one complete UTC hour per key, final once the hour
// has ended and the reader has caught up with the log at least one minute
// later; every published figure is a sum of published hour cells; the 1h
// view is the last complete hour, the 24h view the last 24, the 7d view the
// last 7 complete UTC days. fixedNow is 12:00:00 UTC, so a line at 11:41 is
// in the hour 11:00-12:00, final for a run at 12:02.

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

var (
	rvBusy = fixedNow.Add(-19 * time.Minute) // 11:41:00
	rvT    = fixedNow.Add(2 * time.Minute)   // 12:02:00, when the hour 11:00 is final
)

// rvViewEnd is where a view's published cells must end for a run at now:
// the start of the current UTC hour, or of the current UTC day for 7d.
func rvViewEnd(name string, now time.Time) time.Time {
	if name == "7d" {
		return now.UTC().Truncate(24 * time.Hour)
	}
	return now.UTC().Truncate(time.Hour)
}

func rvSum(pts map[int64]*float64) float64 {
	s := 0.0
	for _, v := range pts {
		if v != nil {
			s += *v
		}
	}
	return s
}

// rvTrafficConsistency holds the round-2 rules within one snapshot:
//   - nothing of the current hour (or, for 7d, the current day) is published;
//   - every non-null point is at least the threshold;
//   - every row is the sum of its key's published points, so no row minus
//     its points isolates a suppressed cell;
//   - total is exactly the listed apps plus other when other is published,
//     per row and per point, so total minus the listed rows isolates nothing;
//   - a listed row reaches the threshold, and a figure over fewer requests
//     than the threshold is not published.
func rvTrafficConsistency(t *testing.T, tr map[string]any, threshold float64, now time.Time) {
	t.Helper()
	if n, _ := rvNum(tr["low_volume_threshold"]); n != threshold {
		t.Errorf("low_volume_threshold = %v, want %v", tr["low_volume_threshold"], threshold)
	}
	for _, wv := range rvList(tr["windows"]) {
		w := rvObj(wv)
		wn := rvStr(w["name"])
		step, _ := rvNum(w["step_seconds"])
		wantStep := map[string]float64{"1h": 3600, "24h": 3600, "7d": 86400}[wn]
		if step != wantStep {
			t.Errorf("%s: step_seconds = %v, want %v", wn, step, wantStep)
		}
		end := rvViewEnd(wn, now)
		rows := rvRows(w)
		series := rvObj(w["series"])
		for key := range series {
			for ts, v := range rvSeries(w, key) {
				if time.Unix(ts, 0).Add(time.Duration(step)*time.Second).After(end) && v != nil {
					t.Errorf("%s %s: the point at %s is published before its interval is complete",
						wn, key, time.Unix(ts, 0).UTC().Format(time.RFC3339))
				}
				if v != nil && *v < threshold {
					t.Errorf("%s %s: the point at %d = %v is below the threshold", wn, key, ts, *v)
				}
			}
		}
		checkRow := func(key string, row map[string]any) float64 {
			n := rvRequests(row)
			pts := rvSeries(w, key)
			if _, ok := series[key]; !ok && n > 0 {
				t.Errorf("%s: %s has a published row but no series", wn, key)
			}
			sum := rvSum(pts)
			if n >= 0 && n != sum {
				t.Errorf("%s %s: the row holds %v requests, its published points %v", wn, key, n, sum)
			}
			if n < 0 && sum != 0 {
				t.Errorf("%s %s: the row is not published, yet its points hold %v", wn, key, sum)
			}
			if n >= 0 && n < threshold {
				t.Errorf("%s %s: %v requests published below the threshold", wn, key, n)
			}
			for _, k := range []string{"rate_per_minute", "error_share", "client_error_share", "p50_ms", "p95_ms", "p99_ms"} {
				if v, _ := rvMetric(row[k]); v != nil && n < threshold {
					t.Errorf("%s %s: %s = %v over fewer requests than the threshold", wn, key, k, *v)
				}
			}
			if n < 0 {
				return 0
			}
			return n
		}
		listed := 0.0
		for name, row := range rows {
			listed += checkRow(name, row)
			if rvRequests(row) < threshold {
				t.Errorf("%s: %s is listed with %v requests", wn, name, rvRequests(row))
			}
		}
		other := checkRow("other", rvObj(w["other"]))
		total := checkRow("total", rvObj(w["total"]))
		if total != listed+other {
			t.Errorf("%s: total %v is not the listed apps (%v) plus a published other (%v)", wn, total, listed, other)
		}
		// Per point as well: total = listed points + other point.
		tp := rvSeries(w, "total")
		for ts, v := range tp {
			want := 0.0
			for name := range rows {
				if p := rvSeries(w, name)[ts]; p != nil {
					want += *p
				}
			}
			if p := rvSeries(w, "other")[ts]; p != nil {
				want += *p
			}
			got := 0.0
			if v != nil {
				got = *v
			}
			if got != want {
				t.Errorf("%s: total at %d is %v, the listed apps and other %v", wn, ts, got, want)
			}
		}
	}
}

// rvRow1h is one key's requests in the 1h view, or -1 when not published.
func rvRow1h(t *testing.T, out, key string) float64 {
	t.Helper()
	return rvRow(t, out, "1h", key)
}

// rvRow is one key's requests in a view, or -1 when it is not published,
// including when the view itself is absent (nothing final has been read).
func rvRow(t *testing.T, out, window, key string) float64 {
	t.Helper()
	var w map[string]any
	for _, wv := range rvList(rvDoc(t, out, "traffic.json")["windows"]) {
		if rvStr(rvObj(wv)["name"]) == window {
			w = rvObj(wv)
		}
	}
	if w == nil {
		return -1
	}
	switch key {
	case "other", "total":
		return rvRequests(rvObj(w[key]))
	}
	return rvRequests(rvRows(w)[key])
}

func TestReviewerTrafficPublishesNothingAboutVisitors(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	var b strings.Builder
	b.WriteString(rvLines(rvBusy, 15, "monitor.example.org", 200, 0.003))
	b.WriteString(rvLines(rvBusy.Add(20*time.Second), 15, "MONITOR.Example.ORG:443", 200, 0.003))
	b.WriteString(rvLines(rvBusy.Add(time.Minute), 12, "staff-only-portal.example.net", 200, 0.003))
	b.WriteString(rvLines(rvBusy.Add(2*time.Minute), 12, "[2001:db8::7]:8443", 404, 0.003))
	b.WriteString(rvLines(rvBusy.Add(3*time.Minute), 12, "203.0.113.200", 404, 0.003))
	rvAppend(t, log, b.String())
	rvRun(t, cfg, rvT)
	out := rvRun(t, cfg, rvT.Add(30*time.Second))

	tr := rvDoc(t, out, "traffic.json")
	if tr["status"] != snapshot.Measured || tr["kind"] != "live measurement" || tr["traffic"] != "organic" {
		t.Fatalf("traffic.json: status %v kind %v traffic %v", tr["status"], tr["kind"], tr["traffic"])
	}
	rvTrafficConsistency(t, tr, 10, rvT)
	w := rvWindow(t, tr, "1h")
	rows := rvRows(w)
	if got := rvRequests(rows["monitor"]); got != 30 {
		t.Errorf("monitor requests = %v; the host is lower-cased and its port removed", got)
	}
	for name := range rows {
		if name != "monitor" {
			t.Errorf("the 1h view lists %q", name)
		}
	}
	if got := rvRequests(rvObj(w["other"])); got != 36 {
		t.Errorf("other requests = %v, want the 36 to hosts no app names", got)
	}
	rvNoNeedles(t, out, "published", rvTrafficNeedles)
	rvNoNeedles(t, out, "published", []string{"example.net", "example.org", "8443"})
	rvNoNeedles(t, cfg.StateDir, "state", rvTrafficNeedles)
}

func TestReviewerTrafficLowVolume(t *testing.T) {
	type batch struct {
		app   string
		at    time.Time
		count int
	}
	h11, h10 := rvBusy, rvBusy.Add(-time.Hour)
	cases := map[string]struct {
		batches      []batch
		listed       map[string]float64 // requests in the 24h view
		hidden       []string
		other, total float64 // 24h view; -1 for not published
	}{
		"one request to a quiet app": {[]batch{{"monitor", h11, 50}, {"bookings", h11, 1}},
			map[string]float64{"monitor": 50}, []string{"bookings"}, -1, 50},
		"the boundary": {[]batch{{"monitor", h11, 50}, {"website", h11, 9}, {"gateway", h11, 10}},
			map[string]float64{"monitor": 50, "gateway": 10}, []string{"website"}, -1, 60},
		"quiet apps together reach the threshold in other": {[]batch{{"monitor", h11, 50}, {"website", h11, 6}, {"bookings", h11, 6}},
			map[string]float64{"monitor": 50}, []string{"website", "bookings"}, 12, 62},
		// Two hours of six requests each: neither hour cell is published, so
		// the app is not listed although it made twelve requests in the day,
		// and other's two cells of six are not published either.
		"suppressed cells do not add up to a row": {[]batch{{"monitor", h11, 50}, {"website", h11, 6}, {"website", h10, 6}},
			map[string]float64{"monitor": 50}, []string{"website"}, -1, 50},
	}
	host := map[string]string{"monitor": "monitor.example.org", "website": "www.example.org",
		"gateway": "auth.example.org", "bookings": "bookings.example.org"}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, log := rvTrafficConfig(t)
			var b strings.Builder
			for _, x := range c.batches {
				dur, status := 0.003, 200
				if x.app != "monitor" {
					dur, status = 9.5, 500 // the quiet visitor's slow failed request
				}
				b.WriteString(rvLines(x.at.Add(time.Duration(len(x.app))*time.Second), x.count, host[x.app], status, dur))
			}
			rvAppend(t, log, b.String())
			out := rvRun(t, cfg, rvT)
			tr := rvDoc(t, out, "traffic.json")
			rvTrafficConsistency(t, tr, 10, rvT)
			w := rvWindow(t, tr, "24h")
			rows := rvRows(w)
			if len(rows) != len(c.listed) {
				t.Errorf("24h lists %v, want %v", rows, c.listed)
			}
			for app, n := range c.listed {
				if got := rvRequests(rows[app]); got != n {
					t.Errorf("24h %s requests = %v, want %v", app, got, n)
				}
			}
			if got := rvRequests(rvObj(w["other"])); got != c.other {
				t.Errorf("24h other = %v, want %v", got, c.other)
			}
			if got := rvRequests(rvObj(w["total"])); got != c.total {
				t.Errorf("24h total = %v, want %v", got, c.total)
			}
			if v, _ := rvMetric(rows["monitor"]["p95_ms"]); v == nil || *v != 5 {
				t.Errorf("monitor p95_ms = %v, want the bucket edge 5", rows["monitor"]["p95_ms"])
			}
			// The quiet visitor's 9.5 s and 500 reach no published figure.
			if v, _ := rvMetric(rvObj(w["total"])["p99_ms"]); v != nil && *v > 5 && c.other < 0 && c.listed["gateway"] == 0 {
				t.Errorf("total p99_ms = %v gives away a hidden request's latency", *v)
			}
			if v, _ := rvMetric(rvObj(w["total"])["error_share"]); v != nil && *v != 0 && c.other < 0 && c.listed["gateway"] == 0 {
				t.Errorf("total error_share = %v gives away a hidden request's failure", *v)
			}
			data, _ := os.ReadFile(filepath.Join(out, "traffic.json"))
			for _, h := range c.hidden {
				if strings.Contains(string(data), `"`+h+`"`) {
					t.Errorf("traffic.json names %s", h)
				}
			}
		})
	}
}

// A threshold below five is never used: Run either refuses the
// configuration or raises it; zero means the default of ten.
func TestReviewerTrafficThresholdFloor(t *testing.T) {
	t.Run("zero is the default", func(t *testing.T) {
		cfg, log := rvTrafficConfig(t)
		cfg.Traffic.LowVolumeThreshold = 0
		rvAppend(t, log, rvLines(rvBusy, 50, "monitor.example.org", 200, 0.003)+rvLines(rvBusy, 9, "bookings.example.org", 200, 0.003))
		out := rvRun(t, cfg, rvT)
		tr := rvDoc(t, out, "traffic.json")
		rvTrafficConsistency(t, tr, 10, rvT)
		if _, ok := rvRows(rvWindow(t, tr, "1h"))["bookings"]; ok {
			t.Errorf("bookings with 9 requests is listed")
		}
	})
	t.Run("one is never used", func(t *testing.T) {
		cfg, log := rvTrafficConfig(t)
		cfg.Traffic.LowVolumeThreshold = 1
		rvAppend(t, log, rvLines(rvBusy, 50, "monitor.example.org", 200, 0.003)+rvLines(rvBusy, 2, "bookings.example.org", 200, 0.003))
		out, err := Run(cfg, Options{Now: func() time.Time { return rvT }, Sleep: func(time.Duration) {}})
		if err != nil {
			return
		}
		tr := rvDoc(t, out, "traffic.json")
		n, _ := rvNum(tr["low_volume_threshold"])
		if n < 5 {
			t.Errorf("a threshold of %v is published", n)
		}
		rvTrafficConsistency(t, tr, n, rvT)
		if _, ok := rvRows(rvWindow(t, tr, "1h"))["bookings"]; ok {
			t.Errorf("bookings with 2 requests is listed")
		}
	})
}

// Nothing of the current hour is published, per app or in total; an hour
// is published only once the reader has caught up a minute after it ended;
// a line that arrives late for a published hour never changes it.
func TestReviewerTrafficOnlyCompleteHours(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 15, "monitor.example.org", 200, 0.003))
	// Half past twelve, with twenty requests already in the current hour.
	now := fixedNow.Add(30 * time.Minute)
	rvAppend(t, log, rvLines(fixedNow.Add(5*time.Minute), 20, "monitor.example.org", 200, 0.003))
	out := rvRun(t, cfg, now)
	tr := rvDoc(t, out, "traffic.json")
	rvTrafficConsistency(t, tr, 10, now)
	for _, wn := range []string{"1h", "24h"} {
		if got := rvRow(t, out, wn, "monitor"); got != 15 {
			t.Errorf("%s monitor = %v, want the 15 of the complete hour only", wn, got)
		}
		if got := rvRow(t, out, wn, "total"); got != 15 {
			t.Errorf("%s total = %v, want the 15 of the complete hour only", wn, got)
		}
	}
	sum := rvDoc(t, out, "summary.json")
	if v, _ := rvMetric(sum["request_rate"]); v == nil || math.Abs(*v-15.0/3600) > 1e-4 {
		t.Errorf("summary request_rate = %v, want the last complete hour's 15", sum["request_rate"])
	}

	// Thirty seconds after one o'clock the hour 12:00 has ended, but the
	// reader has not caught up a minute after it: not final, not published.
	rvAppend(t, log, rvLines(fixedNow.Add(59*time.Minute+50*time.Second), 1, "monitor.example.org", 200, 0.003))
	out = rvRun(t, cfg, fixedNow.Add(time.Hour+30*time.Second))
	rvTrafficConsistency(t, rvDoc(t, out, "traffic.json"), 10, fixedNow.Add(time.Hour+30*time.Second))
	if got := rvRow(t, out, "24h", "monitor"); got != 15 {
		t.Errorf("24h monitor = %v before the hour 12:00 is final", got)
	}
	// A line for 12:59:55 written late, before the hour is final, counts.
	rvAppend(t, log, rvLines(fixedNow.Add(59*time.Minute+55*time.Second), 1, "monitor.example.org", 200, 0.003))
	final := fixedNow.Add(time.Hour + 90*time.Second)
	out = rvRun(t, cfg, final)
	rvTrafficConsistency(t, rvDoc(t, out, "traffic.json"), 10, final)
	if got := rvRow1h(t, out, "monitor"); got != 22 {
		t.Errorf("1h monitor once 12:00 is final = %v, want 22", got)
	}
	if got := rvRow(t, out, "24h", "monitor"); got != 37 {
		t.Errorf("24h monitor = %v, want 37", got)
	}
	// Lines for the published hours that arrive after they are final never
	// change a published figure.
	rvAppend(t, log, rvLines(fixedNow.Add(10*time.Minute), 3, "monitor.example.org", 200, 0.003))
	rvAppend(t, log, rvLines(rvBusy, 4, "monitor.example.org", 200, 0.003))
	later := final.Add(time.Minute)
	out = rvRun(t, cfg, later)
	rvTrafficConsistency(t, rvDoc(t, out, "traffic.json"), 10, later)
	if got := rvRow1h(t, out, "monitor"); got != 22 {
		t.Errorf("a late line changed the published hour: 1h monitor = %v, want 22", got)
	}
	if got := rvRow(t, out, "24h", "monitor"); got != 37 {
		t.Errorf("late lines changed published hours: 24h monitor = %v, want 37", got)
	}
}

func TestReviewerTrafficSummaryFromTheSameStore(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 50, "monitor.example.org", 200, 0.003))
	out := rvRun(t, cfg, rvT)
	sum := rvDoc(t, out, "summary.json")
	if v, st := rvMetric(sum["request_rate"]); st != snapshot.Measured || v == nil || *v < 0.0138 || *v > 0.0140 {
		t.Errorf("request_rate = %v, want 50 an hour (0.0139/s)", sum["request_rate"])
	}
	if v, st := rvMetric(sum["latency_p95_ms"]); st != snapshot.Measured || v == nil || *v != 5 {
		t.Errorf("latency_p95_ms = %v", sum["latency_p95_ms"])
	}
	if v, st := rvMetric(sum["error_share"]); st != snapshot.Measured || v == nil || *v != 0 {
		t.Errorf("error_share = %v", sum["error_share"])
	}
}

func TestReviewerTrafficNoDataIsNeverZero(t *testing.T) {
	cases := map[string]func(t *testing.T, log string) string{
		"log not configured": func(t *testing.T, log string) string { return "" },
		"log empty": func(t *testing.T, log string) string {
			os.WriteFile(log, nil, 0o644)
			return log
		},
		"log absent": func(t *testing.T, log string) string { return log },
		"only malformed lines": func(t *testing.T, log string) string {
			os.WriteFile(log, []byte("not json\n{\"ts\":\"2026-12-06T11:41:00Z\",\"request\":{\"host\":\"monitor.example.org\"},\"status\":200,\"duration\":0.1}\n\x00\xff\n"), 0o644)
			return log
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, log := rvTrafficConfig(t)
			cfg.Sources.CaddyAccessLog = mk(t, log)
			out := rvRun(t, cfg, rvT)
			tr := rvDoc(t, out, "traffic.json")
			if tr["status"] == snapshot.Measured || strings.TrimSpace(rvStr(tr["reason"])) == "" {
				t.Errorf("status %v reason %q", tr["status"], tr["reason"])
			}
			if name == "log not configured" && tr["status"] != snapshot.NotMeasured {
				t.Errorf("an unset log reads %v, want not measured", tr["status"])
			}
			rvNoMeasuredMetric(t, "traffic.json", tr)
			for _, wv := range rvList(tr["windows"]) {
				w := rvObj(wv)
				if len(rvRows(w)) != 0 {
					t.Errorf("%s lists apps with no data", w["name"])
				}
				for key := range rvObj(w["series"]) {
					for ts, v := range rvSeries(w, key) {
						if v != nil {
							t.Errorf("%s series %s at %d = %v with no data", w["name"], key, ts, *v)
						}
					}
				}
			}
			sum := rvDoc(t, out, "summary.json")
			for _, k := range []string{"request_rate", "latency_p95_ms", "error_share"} {
				if v, st := rvMetric(sum[k]); v != nil || st == snapshot.Measured {
					t.Errorf("summary %s with no data: %v", k, sum[k])
				}
			}
			if name == "only malformed lines" {
				if n, _ := rvNum(tr["skipped_lines"]); n < 2 {
					t.Errorf("skipped_lines = %v", tr["skipped_lines"])
				}
			}
			rvNoNeedles(t, out, "published", []string{"access.log", "absent"})
		})
	}
}

func TestReviewerTrafficOldAndFutureLines(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 20, "monitor.example.org", 200, 0.003))
	rvAppend(t, log, rvLines(fixedNow.Add(time.Hour), 20, "monitor.example.org", 200, 0.003))
	rvAppend(t, log, rvLines(fixedNow.Add(-8*24*time.Hour), 20, "monitor.example.org", 200, 0.003))
	out := rvRun(t, cfg, rvT)
	if got := rvRow(t, out, "24h", "monitor"); got != 20 {
		t.Errorf("24h monitor = %v; lines over 7 days old or an hour ahead are skipped", got)
	}
	// Two hours later the future-dated lines are not counted either: they
	// were skipped when read, not stored to appear later.
	later := rvT.Add(2 * time.Hour)
	out = rvRun(t, cfg, later)
	tr := rvDoc(t, out, "traffic.json")
	rvTrafficConsistency(t, tr, 10, later)
	if got := rvRow(t, out, "24h", "monitor"); got != 20 {
		t.Errorf("24h monitor two hours later = %v", got)
	}
	if n, _ := rvNum(tr["skipped_lines"]); n < 40 {
		t.Errorf("skipped_lines = %v, want the 40 out-of-range lines", tr["skipped_lines"])
	}
}

func TestReviewerTrafficOverlongLine(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	var b strings.Builder
	b.WriteString(rvLines(fixedNow.Add(-29*time.Minute), 10, "monitor.example.org", 200, 0.003))
	b.WriteString(`{"ts":` + itoa(int(fixedNow.Add(-27*time.Minute).Unix())) + `,"request":{"host":"monitor.example.org"},"pad":"`)
	b.WriteString(strings.Repeat("x", 20<<20))
	b.WriteString("\"}\n")
	b.WriteString(rvLines(fixedNow.Add(-24*time.Minute), 12, "monitor.example.org", 200, 0.003))
	os.WriteFile(log, []byte(b.String()), 0o644)
	var out string
	for i := 0; i < 3; i++ {
		out = rvRun(t, cfg, rvT.Add(time.Duration(i)*30*time.Second))
	}
	tr := rvDoc(t, out, "traffic.json")
	if got := rvRow1h(t, out, "monitor"); got != 22 {
		t.Errorf("monitor requests = %v, want the 22 lines around the 20 MiB line", got)
	}
	if n, _ := rvNum(tr["skipped_lines"]); n < 1 {
		t.Errorf("skipped_lines = %v", tr["skipped_lines"])
	}
}

// The cursor never resumes in the middle of a line: the tail of a line cut
// at the 16 MiB per-run limit is not read as a line of its own.
func TestReviewerTrafficCursorNeverResumesMidLine(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	head := rvLines(fixedNow.Add(-29*time.Minute), 10, "monitor.example.org", 200, 0.003)
	prefix := `{"pad":"`
	injected := strings.TrimSuffix(rvCaddyLine(fixedNow.Add(-23*time.Minute), "monitor.example.org", 200, 0.003), "\n")
	junk := (16 << 20) - len(head) - len(prefix)
	var b strings.Builder
	b.WriteString(head)
	b.WriteString(prefix)
	b.WriteString(strings.Repeat("x", junk))
	b.WriteString(injected) // starts at exactly 16 MiB
	b.WriteString("   \n")
	b.WriteString(rvLines(fixedNow.Add(-24*time.Minute), 12, "monitor.example.org", 200, 0.003))
	os.WriteFile(log, []byte(b.String()), 0o644)
	var out string
	for i := 0; i < 3; i++ {
		out = rvRun(t, cfg, rvT.Add(time.Duration(i)*30*time.Second))
	}
	if got := rvRow1h(t, out, "monitor"); got != 22 {
		t.Errorf("monitor requests = %v, want 22; the tail of a cut line was read as a line", got)
	}
}

// A log larger than the per-run limit is read over several runs, each line
// exactly once. While the reader has not caught up with the end of the log,
// the hour is not final, so no partial count is ever published.
func TestReviewerTrafficPerRunLimit(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	line := rvCaddyLine(fixedNow.Add(-29*time.Minute), "monitor.example.org", 200, 0.003)
	n := (20 << 20) / len(line)
	os.WriteFile(log, []byte(strings.Repeat(line, n)), 0o644)
	out := rvRun(t, cfg, rvT)
	if got := rvRow1h(t, out, "monitor"); got >= 0 {
		t.Errorf("the first run, which read at most 16 MiB of %d lines, published %v", n, got)
	}
	rvRun(t, cfg, rvT.Add(30*time.Second))
	out = rvRun(t, cfg, rvT.Add(60*time.Second))
	if got := rvRow1h(t, out, "monitor"); got != float64(n) {
		t.Errorf("after three runs monitor requests = %v, want %d", got, n)
	}
}

// Rotation and truncation: the second batch is in a later hour, because a
// line for an hour already published never changes it.
func TestReviewerTrafficRotation(t *testing.T) {
	h10 := fixedNow.Add(-89 * time.Minute) // 10:31
	h11 := fixedNow.Add(-24 * time.Minute) // 11:36
	cases := map[string]struct {
		first, second int
		change        func(log string)
	}{
		"renamed and replaced":                {15, 12, func(log string) { os.Rename(log, log+".1") }},
		"new file longer than the old offset": {11, 30, func(log string) { os.Rename(log, log+".1") }},
		"truncated in place":                  {15, 11, func(log string) { os.Truncate(log, 0) }},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, log := rvTrafficConfig(t)
			rvAppend(t, log, rvLines(h10, c.first, "monitor.example.org", 200, 0.003))
			rvRun(t, cfg, fixedNow.Add(-58*time.Minute)) // 11:02, the hour 10:00 is final
			c.change(log)
			rvAppend(t, log, rvLines(h11, c.second, "monitor.example.org", 200, 0.003))
			out := rvRun(t, cfg, rvT)
			if got := rvRow(t, out, "24h", "monitor"); got != float64(c.first+c.second) {
				t.Errorf("24h monitor = %v, want %d", got, c.first+c.second)
			}
			if got := rvRow1h(t, out, "monitor"); got != float64(c.second) {
				t.Errorf("1h monitor = %v, want %d", got, c.second)
			}
		})
	}
}

// When the log becomes unreadable, the hours already published stay
// published but are never shown as current: nothing reads measured later
// than the last good read, and no later hour reads as a zero.
func TestReviewerTrafficUnreadableKeepsAgeNotFreshness(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 30, "monitor.example.org", 200, 0.003))
	rvRun(t, cfg, rvT)
	os.Remove(log)
	os.Mkdir(log, 0o755) // the path now cannot be read as a file
	later := fixedNow.Add(65 * time.Minute)
	out := rvRun(t, cfg, later)
	tr := rvDoc(t, out, "traffic.json")
	if tr["status"] != snapshot.Unavailable || strings.TrimSpace(rvStr(tr["reason"])) == "" {
		t.Errorf("an unreadable log: status %v reason %q", tr["status"], tr["reason"])
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["status"] == snapshot.Measured {
				if at, err := time.Parse(time.RFC3339, rvStr(x["measured_at"])); err != nil || at.After(rvT) {
					t.Errorf("a metric reads measured at %v, after the last good read at %s", x["measured_at"], rvT.Format(time.RFC3339))
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(tr)
	for _, wv := range rvList(tr["windows"]) {
		w := rvObj(wv)
		for key := range rvObj(w["series"]) {
			for ts, v := range rvSeries(w, key) {
				if ts >= fixedNow.Unix() && v != nil {
					t.Errorf("%s series %s at %d = %v, after the log became unreadable", w["name"], key, ts, *v)
				}
			}
		}
	}
	sum := rvDoc(t, out, "summary.json")
	if m := rvObj(sum["request_rate"]); m["status"] == snapshot.Measured {
		if at, err := time.Parse(time.RFC3339, rvStr(m["measured_at"])); err != nil || at.After(rvT) {
			t.Errorf("summary request_rate reads as current: %v", m)
		}
	}
}

// A log path that is not a regular file (here a named pipe with no writer)
// must not hang the collector: opening a FIFO for reading blocks until a
// writer appears, and a hung run holds the lock, so nothing is published.
func TestReviewerTrafficFIFODoesNotHang(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	if err := syscall.Mkfifo(log, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Run(cfg, Options{Now: func() time.Time { return fixedNow }, Sleep: func(time.Duration) {}})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		out := filepath.Join(cfg.OutDir, "current")
		if tr := rvDoc(t, out, "traffic.json"); tr["status"] == snapshot.Measured {
			t.Errorf("a FIFO reads as measured")
		}
	case <-time.After(20 * time.Second):
		// Unblock the reader so the test process can finish.
		if f, err := os.OpenFile(log, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("Run hung opening a named pipe at the log path")
	}
}

// When the collector's private state is lost (a rebuild, a restore, a
// reinstall) while the log has been rotated, the hours it published before
// must not be published again with a different count: the difference would
// isolate the requests in the rotated-away file, which can be fewer than
// the threshold. Earlier snapshots stay on disk and may have been copied.
// Here hour 10:00 was published as 25; after the state is lost only 20 of
// its lines remain in the log, so the hour must read 25 or not be published.
func TestReviewerTrafficStateLossNeverRepublishesAnHour(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	h10 := fixedNow.Add(-2 * time.Hour)
	early := rvLines(h10.Add(10*time.Minute), 5, "monitor.example.org", 200, 0.003)
	late := rvLines(h10.Add(40*time.Minute), 20, "monitor.example.org", 200, 0.003)
	rvAppend(t, log, early+late)
	out := rvRun(t, cfg, fixedNow.Add(-58*time.Minute)) // 11:02, hour 10:00 final
	if got := rvRow1h(t, out, "monitor"); got != 25 {
		t.Fatalf("hour 10:00 = %v, want 25", got)
	}
	// The log is rotated (the 10:10 lines are now in another file) and the
	// state folder is lost.
	os.WriteFile(log+".1", []byte(early), 0o644)
	os.WriteFile(log, []byte(late), 0o644)
	os.RemoveAll(cfg.StateDir)
	for _, at := range []time.Duration{-57 * time.Minute, 2 * time.Minute} {
		now := fixedNow.Add(at)
		out = rvRun(t, cfg, now)
		tr := rvDoc(t, out, "traffic.json")
		for _, wv := range rvList(tr["windows"]) {
			w := rvObj(wv)
			if v := rvSeries(w, "monitor")[h10.Unix()]; v != nil && *v != 25 {
				t.Errorf("%s at %s: hour 10:00 is published again as %v, not 25", w["name"], now.Format(time.RFC3339), *v)
			}
		}
	}
}
