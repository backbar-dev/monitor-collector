package collect

// Reviewer tests for C18, traffic from Caddy's access log (traffic.json and
// the request fields of summary.json). fixedNow is 12:00:00 UTC, a bucket
// boundary, so a line at 11:41 is in the complete bucket 11:40-11:45.

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

var rvBusy = fixedNow.Add(-19 * time.Minute) // 11:41:00

func TestReviewerTrafficPublishesNothingAboutVisitors(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	var b strings.Builder
	b.WriteString(rvLines(rvBusy, 15, "monitor.example.org", 200, 0.003))
	b.WriteString(rvLines(rvBusy.Add(20*time.Second), 15, "MONITOR.Example.ORG:443", 200, 0.003))
	b.WriteString(rvLines(rvBusy.Add(time.Minute), 12, "staff-only-portal.example.net", 200, 0.003))
	b.WriteString(rvLines(rvBusy.Add(2*time.Minute), 12, "[2001:db8::7]:8443", 404, 0.003))
	b.WriteString(rvLines(rvBusy.Add(3*time.Minute), 12, "203.0.113.200", 404, 0.003))
	rvAppend(t, log, b.String())
	rvRun(t, cfg, fixedNow)
	out := rvRun(t, cfg, fixedNow.Add(30*time.Second))

	tr := rvDoc(t, out, "traffic.json")
	if tr["status"] != snapshot.Measured || tr["kind"] != "live measurement" || tr["traffic"] != "organic" {
		t.Fatalf("traffic.json: status %v kind %v traffic %v", tr["status"], tr["kind"], tr["traffic"])
	}
	w := rvWindow(t, tr, "1h")
	rows := rvRows(w)
	if got := rvRequests(rows["monitor"]); got != 30 {
		t.Errorf("monitor requests = %v; the host is lower-cased and its port removed", got)
	}
	for name := range rows {
		if name != "monitor" {
			t.Errorf("the 1h window lists %q", name)
		}
	}
	if got := rvRequests(rvObj(w["other"])); got != 36 {
		t.Errorf("other requests = %v, want the 36 to hosts no app names", got)
	}
	rvNoNeedles(t, out, "published", rvTrafficNeedles)
	rvNoNeedles(t, out, "published", []string{"example.net", "example.org", "8443"})
	// The design: nothing but ts, host, status and duration is decoded or
	// stored.
	rvNoNeedles(t, cfg.StateDir, "state", rvTrafficNeedles)
}

// rvLowVolumeCheck holds, in every window, the threshold rule for rows,
// series points, quantiles and shares.
func rvLowVolumeCheck(t *testing.T, tr map[string]any, threshold float64, hidden []string) {
	t.Helper()
	if n, _ := rvNum(tr["low_volume_threshold"]); n != threshold {
		t.Errorf("low_volume_threshold = %v, want %v", tr["low_volume_threshold"], threshold)
	}
	for _, wv := range rvList(tr["windows"]) {
		w := rvObj(wv)
		wn := rvStr(w["name"])
		check := func(label string, row map[string]any) {
			n := rvRequests(row)
			if n >= 0 && n < threshold {
				t.Errorf("%s %s: %v requests are published below the threshold", wn, label, n)
			}
			for _, k := range []string{"error_share", "client_error_share", "p50_ms", "p95_ms", "p99_ms", "rate_per_minute"} {
				v, st := rvMetric(row[k])
				if v != nil && n < threshold {
					t.Errorf("%s %s: %s = %v is published over fewer requests than the threshold", wn, label, k, *v)
				}
				if v == nil && n < threshold && st != snapshot.NotPublished && n >= 0 {
					t.Errorf("%s %s: %s is %q, want not published", wn, label, k, st)
				}
			}
			if v, st := rvMetric(row["requests"]); v == nil && st != snapshot.NotPublished && st != snapshot.NotMeasured && st != snapshot.Unavailable {
				t.Errorf("%s %s: requests has the status %q", wn, label, st)
			}
		}
		for name, row := range rvRows(w) {
			check(name, row)
			if n := rvRequests(row); n < threshold {
				t.Errorf("%s: %s is listed with %v requests", wn, name, n)
			}
		}
		check("other", rvObj(w["other"]))
		check("total", rvObj(w["total"]))
		if n := rvRequests(rvObj(w["other"])); n < 0 {
			if _, st := rvMetric(rvObj(w["other"])["requests"]); st != snapshot.NotPublished {
				t.Errorf("%s other below the threshold has the status %q, want not published", wn, st)
			}
		}
		for key := range rvObj(w["series"]) {
			for _, h := range hidden {
				if key == h {
					t.Errorf("%s: a series is published for %s, which is below the threshold", wn, h)
				}
			}
			for ts, v := range rvSeries(w, key) {
				if v != nil && *v < threshold {
					t.Errorf("%s series %s at %d = %v, below the threshold", wn, key, ts, *v)
				}
			}
		}
		for _, h := range hidden {
			if _, ok := rvRows(w)[h]; ok {
				t.Errorf("%s lists %s, which is below the threshold", wn, h)
			}
		}
	}
}

func TestReviewerTrafficLowVolume(t *testing.T) {
	cases := map[string]struct {
		counts      map[string]int
		listed      []string
		hidden      []string
		otherPublic bool
	}{
		// One visitor's single request to a quiet app.
		"one request to a quiet app": {map[string]int{"monitor": 50, "bookings": 1}, []string{"monitor"}, []string{"bookings"}, false},
		// Nine is below a threshold of ten; ten is not.
		"the boundary": {map[string]int{"monitor": 50, "website": 9, "gateway": 10}, []string{"monitor", "gateway"},
			[]string{"website"}, false},
		// Quiet apps together reach the threshold in other.
		"other reaches the threshold": {map[string]int{"monitor": 50, "website": 6, "bookings": 6}, []string{"monitor"},
			[]string{"website", "bookings"}, true},
	}
	host := map[string]string{"monitor": "monitor.example.org", "website": "www.example.org",
		"gateway": "auth.example.org", "bookings": "bookings.example.org"}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, log := rvTrafficConfig(t)
			for app, n := range c.counts {
				dur := 0.003
				status := 200
				if app != "monitor" {
					dur, status = 9.5, 500 // the quiet visitor's slow failed request
				}
				rvAppend(t, log, rvLines(rvBusy.Add(time.Duration(len(app))*time.Second), n, host[app], status, dur))
			}
			out := rvRun(t, cfg, fixedNow)
			tr := rvDoc(t, out, "traffic.json")
			rvLowVolumeCheck(t, tr, 10, c.hidden)
			for _, wn := range []string{"1h", "24h", "7d"} {
				w := rvWindow(t, tr, wn)
				rows := rvRows(w)
				if len(rows) != len(c.listed) {
					t.Errorf("%s lists %d apps, want %v", wn, len(rows), c.listed)
				}
				for _, app := range c.listed {
					if got := rvRequests(rows[app]); got != float64(c.counts[app]) {
						t.Errorf("%s %s requests = %v", wn, app, got)
					}
				}
				other := rvRequests(rvObj(w["other"]))
				if c.otherPublic && other != 12 {
					t.Errorf("%s other = %v, want 12", wn, other)
				}
				if !c.otherPublic && other >= 0 {
					t.Errorf("%s other = %v is published below the threshold", wn, other)
				}
				// Quantiles are the histogram's upper edge: 3 ms reads 5.
				if v, _ := rvMetric(rows["monitor"]["p95_ms"]); v == nil || *v != 5 {
					t.Errorf("%s monitor p95_ms = %v, want the bucket edge 5", wn, rows["monitor"]["p95_ms"])
				}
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
		out := rvRun(t, cfg, fixedNow)
		rvLowVolumeCheck(t, rvDoc(t, out, "traffic.json"), 10, []string{"bookings"})
	})
	t.Run("one is never used", func(t *testing.T) {
		cfg, log := rvTrafficConfig(t)
		cfg.Traffic.LowVolumeThreshold = 1
		rvAppend(t, log, rvLines(rvBusy, 50, "monitor.example.org", 200, 0.003)+rvLines(rvBusy, 2, "bookings.example.org", 200, 0.003))
		out, err := Run(cfg, Options{Now: func() time.Time { return fixedNow }, Sleep: func(time.Duration) {}})
		if err != nil {
			return
		}
		tr := rvDoc(t, out, "traffic.json")
		n, _ := rvNum(tr["low_volume_threshold"])
		if n < 5 {
			t.Errorf("a threshold of %v is published", n)
		}
		rvLowVolumeCheck(t, tr, n, []string{"bookings"})
	})
}

func TestReviewerTrafficOnlyCompleteBuckets(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	now := fixedNow.Add(2 * time.Minute) // 12:02; the bucket 12:00-12:05 is not complete
	rvAppend(t, log, rvLines(fixedNow.Add(30*time.Second), 20, "monitor.example.org", 200, 0.003))
	out := rvRun(t, cfg, now)
	tr := rvDoc(t, out, "traffic.json")
	if tr["status"] != snapshot.NotMeasured || strings.TrimSpace(rvStr(tr["reason"])) == "" {
		t.Errorf("no complete bucket yet: status %v reason %q", tr["status"], tr["reason"])
	}
	rvNoMeasuredMetric(t, "traffic.json", tr)
	for _, wv := range rvList(tr["windows"]) {
		w := rvObj(wv)
		for key := range rvObj(w["series"]) {
			for ts, v := range rvSeries(w, key) {
				if ts >= fixedNow.Unix() || v != nil {
					t.Errorf("%s series %s publishes %d = %v before its bucket is complete", w["name"], key, ts, v)
				}
			}
		}
	}
	sum := rvDoc(t, out, "summary.json")
	for _, k := range []string{"request_rate", "latency_p95_ms", "error_share"} {
		if v, _ := rvMetric(sum[k]); v != nil {
			t.Errorf("summary %s = %v before any bucket is complete", k, *v)
		}
	}
	// Once the bucket is complete the same lines are counted, once.
	rvRun(t, cfg, fixedNow.Add(5*time.Minute+10*time.Second))
	out = rvRun(t, cfg, fixedNow.Add(5*time.Minute+40*time.Second))
	if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"]); got != 20 {
		t.Errorf("monitor requests after the bucket completed = %v, want 20", got)
	}
}

func TestReviewerTrafficSummaryFromTheSameStore(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 50, "monitor.example.org", 200, 0.003))
	out := rvRun(t, cfg, fixedNow)
	sum := rvDoc(t, out, "summary.json")
	if v, st := rvMetric(sum["request_rate"]); st != snapshot.Measured || v == nil || *v < 0.0138 || *v > 0.0140 {
		t.Errorf("request_rate = %v, want 50 an hour (0.0139/s)", sum["request_rate"])
	}
	if v, st := rvMetric(sum["latency_p95_ms"]); st != snapshot.Measured || v == nil || *v != 5 {
		t.Errorf("latency_p95_ms = %v", sum["latency_p95_ms"])
	}
	// No errors in 50 requests is a measured zero, not a gap.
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
			out := rvRun(t, cfg, fixedNow)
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
	out := rvRun(t, cfg, fixedNow)
	if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "7d"))["monitor"]); got != 20 {
		t.Errorf("7d monitor requests = %v; lines over 7 days old or an hour ahead are skipped", got)
	}
	// Two hours later the future-dated lines are not counted either: they
	// were skipped when read, not stored to appear later.
	out = rvRun(t, cfg, fixedNow.Add(2*time.Hour))
	tr := rvDoc(t, out, "traffic.json")
	if got := rvRequests(rvRows(rvWindow(t, tr, "7d"))["monitor"]); got != 20 {
		t.Errorf("7d monitor requests two hours later = %v", got)
	}
	if n, _ := rvNum(tr["skipped_lines"]); n < 40 {
		t.Errorf("skipped_lines = %v, want the 40 out-of-range lines", tr["skipped_lines"])
	}
}

func TestReviewerTrafficOverlongLine(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	var b strings.Builder
	b.WriteString(rvLines(fixedNow.Add(-29*time.Minute), 10, "monitor.example.org", 200, 0.003))
	b.WriteString(`{"ts":1796554860,"request":{"host":"monitor.example.org"},"pad":"`)
	b.WriteString(strings.Repeat("x", 20<<20))
	b.WriteString("\"}\n")
	b.WriteString(rvLines(fixedNow.Add(-24*time.Minute), 12, "monitor.example.org", 200, 0.003))
	os.WriteFile(log, []byte(b.String()), 0o644)
	var out string
	for i := 0; i < 3; i++ {
		out = rvRun(t, cfg, fixedNow.Add(time.Duration(i)*30*time.Second))
	}
	tr := rvDoc(t, out, "traffic.json")
	if got := rvRequests(rvRows(rvWindow(t, tr, "1h"))["monitor"]); got != 22 {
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
		out = rvRun(t, cfg, fixedNow.Add(time.Duration(i)*30*time.Second))
	}
	if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"]); got != 22 {
		t.Errorf("monitor requests = %v, want 22; the tail of a cut line was read as a line", got)
	}
}

// A log larger than the per-run limit is read over several runs, each line
// exactly once, including the line the limit falls in.
func TestReviewerTrafficPerRunLimit(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	line := rvCaddyLine(fixedNow.Add(-29*time.Minute), "monitor.example.org", 200, 0.003)
	n := (20 << 20) / len(line)
	os.WriteFile(log, []byte(strings.Repeat(line, n)), 0o644)
	out := rvRun(t, cfg, fixedNow)
	first := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"])
	if first >= float64(n) || first > float64((16<<20)/len(line)) {
		t.Errorf("the first run counted %v of %d lines; it may read at most 16 MiB", first, n)
	}
	rvRun(t, cfg, fixedNow.Add(30*time.Second))
	out = rvRun(t, cfg, fixedNow.Add(60*time.Second))
	if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"]); got != float64(n) {
		t.Errorf("after three runs monitor requests = %v, want %d", got, n)
	}
}

func TestReviewerTrafficRotation(t *testing.T) {
	t.Run("renamed and replaced", func(t *testing.T) {
		cfg, log := rvTrafficConfig(t)
		rvAppend(t, log, rvLines(fixedNow.Add(-29*time.Minute), 15, "monitor.example.org", 200, 0.003))
		rvRun(t, cfg, fixedNow)
		os.Rename(log, log+".1")
		rvAppend(t, log, rvLines(fixedNow.Add(-24*time.Minute), 12, "monitor.example.org", 200, 0.003))
		out := rvRun(t, cfg, fixedNow.Add(30*time.Second))
		if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"]); got != 27 {
			t.Errorf("monitor requests after rotation = %v, want 27", got)
		}
	})
	t.Run("rotated mid-run, new file longer than the old offset", func(t *testing.T) {
		cfg, log := rvTrafficConfig(t)
		rvAppend(t, log, rvLines(fixedNow.Add(-29*time.Minute), 11, "monitor.example.org", 200, 0.003))
		rvRun(t, cfg, fixedNow)
		os.Rename(log, log+".1")
		rvAppend(t, log, rvLines(fixedNow.Add(-24*time.Minute), 30, "monitor.example.org", 200, 0.003))
		out := rvRun(t, cfg, fixedNow.Add(30*time.Second))
		if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"]); got != 41 {
			t.Errorf("monitor requests = %v, want 41; the new file is read from its start", got)
		}
	})
	t.Run("truncated in place", func(t *testing.T) {
		cfg, log := rvTrafficConfig(t)
		rvAppend(t, log, rvLines(fixedNow.Add(-29*time.Minute), 15, "monitor.example.org", 200, 0.003))
		rvRun(t, cfg, fixedNow)
		os.Truncate(log, 0)
		rvAppend(t, log, rvLines(fixedNow.Add(-24*time.Minute), 11, "monitor.example.org", 200, 0.003))
		out := rvRun(t, cfg, fixedNow.Add(30*time.Second))
		if got := rvRequests(rvRows(rvWindow(t, rvDoc(t, out, "traffic.json"), "1h"))["monitor"]); got != 26 {
			t.Errorf("monitor requests after truncation = %v, want 26", got)
		}
	})
}

// When the log becomes unreadable, the buckets already read stay published
// but are never shown as current: nothing reads measured later than the
// last good read, and no bucket after it reads as a zero.
func TestReviewerTrafficUnreadableKeepsAgeNotFreshness(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	rvAppend(t, log, rvLines(rvBusy, 30, "monitor.example.org", 200, 0.003))
	rvRun(t, cfg, fixedNow)
	os.Remove(log)
	os.Mkdir(log, 0o755) // the path now cannot be read as a file
	later := fixedNow.Add(20 * time.Minute)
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
				if at, err := time.Parse(time.RFC3339, rvStr(x["measured_at"])); err != nil || at.After(fixedNow) {
					t.Errorf("a metric reads measured at %v, after the last good read at %s", x["measured_at"], fixedNow.Format(time.RFC3339))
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
		if at, err := time.Parse(time.RFC3339, rvStr(m["measured_at"])); err != nil || at.After(fixedNow) {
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
