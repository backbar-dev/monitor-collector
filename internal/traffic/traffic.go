// Package traffic counts requests from the proxy's JSON access log: per app
// and per five-minute bucket, the number of requests, client and server
// errors, and a fixed latency histogram. Only four fields of each line are
// decoded (ts, request.host, status, duration); the address, path, query,
// headers and user name are never read into memory beyond the decoder, and
// never kept or published.
package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Bounds.
const (
	MaxReadPerRun    = 16 << 20
	MaxLine          = 16 << 10
	Bucket           = 5 * time.Minute
	Keep             = 7 * 24 * time.Hour
	ClockSkew        = 5 * time.Minute
	DefaultThreshold = 10
	MinThreshold     = 5
	// Other is the key for requests to a host on no app's list.
	Other = "other"
)

// Edges are the latency histogram's upper bucket edges in milliseconds; a
// last bucket holds everything slower.
var Edges = []float64{1, 2, 5, 10, 20, 50, 100, 200, 300, 500, 750, 1000, 2000, 5000, 10000}

// Agg is one app's requests in one bucket.
type Agg struct {
	N    int   `json:"n"`
	E4   int   `json:"e4"`
	E5   int   `json:"e5"`
	Hist []int `json:"h"`
}

func (a *Agg) add(b *Agg) {
	a.N += b.N
	a.E4 += b.E4
	a.E5 += b.E5
	if a.Hist == nil {
		a.Hist = make([]int, len(Edges)+1)
	}
	for i, v := range b.Hist {
		a.Hist[i] += v
	}
}

// Cursor is how far the log has been read.
type Cursor struct {
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Offset int64  `json:"offset"`
	// Skipping is true while the rest of an overlong line is being passed.
	Skipping bool `json:"skipping"`
}

// State is kept in the collector's private folder.
type State struct {
	Cursor   Cursor                    `json:"cursor"`
	Buckets  map[int64]map[string]*Agg `json:"buckets"`
	Skipped  int                       `json:"skipped"`
	Good     int                       `json:"good"`
	LastRead int64                     `json:"last_read"`
	// CaughtUp is the last time a read reached the end of the log, so every
	// line written before it has been counted.
	CaughtUp int64 `json:"caught_up"`
	// Final is the end of the last hour published as final (Unix seconds).
	// A line for an hour before it is skipped, so a published hour never
	// changes.
	Final int64 `json:"final"`
	path  string
}

// Fresh reports whether the state is new: nothing has been read into it.
func (st *State) Fresh() bool { return st.LastRead == 0 && st.Final == 0 && len(st.Buckets) == 0 }

// Resume sets the final watermark from the end of the newest window an
// earlier snapshot published, so a state that was lost never publishes an
// hour again with a different count.
func (st *State) Resume(final time.Time) {
	if final.Unix() > st.Final {
		st.Final = final.Unix()
	}
}

// Load reads the state from stateDir.
func Load(stateDir string) *State {
	st := &State{path: filepath.Join(stateDir, "traffic.json"), Buckets: map[int64]map[string]*Agg{}}
	if data, err := bounded.ReadFile(st.path, 64<<20); err == nil {
		_ = json.Unmarshal(data, st)
	}
	if st.Buckets == nil {
		st.Buckets = map[int64]map[string]*Agg{}
	}
	return st
}

// Save writes the state atomically.
func (st *State) Save() error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := st.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, st.path)
}

type line struct {
	Ts      *float64 `json:"ts"`
	Request struct {
		Host string `json:"host"`
	} `json:"request"`
	Status   int      `json:"status"`
	Duration *float64 `json:"duration"`
}

// Read reads the log from the cursor, at most MaxReadPerRun bytes, and
// counts each complete line once. hosts maps a lower-case host to its app.
func (st *State) Read(path string, hosts map[string]string, now time.Time) error {
	// The log must be a regular file: a named pipe would block the open and
	// hold the collector's lock, and a link could point the reader elsewhere.
	if li, err := os.Lstat(path); err != nil {
		return err
	} else if !li.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	var dev, ino uint64
	if s, ok := info.Sys().(*syscall.Stat_t); ok {
		dev, ino = uint64(s.Dev), uint64(s.Ino)
	}
	c := &st.Cursor
	if c.Dev != dev || c.Ino != ino || info.Size() < c.Offset {
		// A new file (rotated) or one cut short: read it from its start.
		*c = Cursor{Dev: dev, Ino: ino}
	}
	if _, err := f.Seek(c.Offset, io.SeekStart); err != nil {
		return err
	}
	buf, err := io.ReadAll(io.LimitReader(f, MaxReadPerRun))
	if err != nil {
		return err
	}
	st.LastRead = now.Unix()
	consumed := 0
	for consumed < len(buf) {
		nl := bytes.IndexByte(buf[consumed:], '\n')
		if nl < 0 {
			// No end of line in what was read. If the read was full, the
			// line is longer than any line counted: pass over it.
			if len(buf) == MaxReadPerRun && consumed == 0 {
				if !c.Skipping {
					st.Skipped++
				}
				c.Skipping = true
				consumed = len(buf)
			}
			break
		}
		ln := buf[consumed : consumed+nl]
		consumed += nl + 1
		if c.Skipping {
			c.Skipping = false
			continue
		}
		st.count(ln, hosts, now)
	}
	c.Offset += int64(consumed)
	if c.Offset >= info.Size() && !c.Skipping {
		st.CaughtUp = now.Unix()
	}
	st.prune(now)
	return nil
}

func (st *State) count(ln []byte, hosts map[string]string, now time.Time) {
	ln = bytes.TrimSpace(ln)
	if len(ln) == 0 {
		return
	}
	var l line
	if len(ln) > MaxLine || json.Unmarshal(ln, &l) != nil || l.Ts == nil || l.Duration == nil || l.Status < 100 || l.Status > 599 ||
		math.IsNaN(*l.Ts) || math.IsInf(*l.Ts, 0) || *l.Duration < 0 {
		st.Skipped++
		return
	}
	at := time.Unix(0, int64(*l.Ts*1e9))
	if at.After(now.Add(ClockSkew)) || now.Sub(at) > Keep {
		st.Skipped++
		return
	}
	host := strings.ToLower(l.Request.Host)
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	app, ok := hosts[host]
	if !ok {
		app = Other
	}
	if st.Final > 0 && at.Unix() < st.Final {
		st.Skipped++
		return
	}
	b := at.Truncate(Bucket).Unix()
	m := st.Buckets[b]
	if m == nil {
		m = map[string]*Agg{}
		st.Buckets[b] = m
	}
	a := m[app]
	if a == nil {
		a = &Agg{Hist: make([]int, len(Edges)+1)}
		m[app] = a
	}
	a.N++
	switch {
	case l.Status >= 500:
		a.E5++
	case l.Status >= 400:
		a.E4++
	}
	ms := *l.Duration * 1000
	i := sort.SearchFloat64s(Edges, ms)
	a.Hist[i]++
	st.Good++
}

func (st *State) prune(now time.Time) {
	for b := range st.Buckets {
		if now.Sub(time.Unix(b, 0)) > Keep+Bucket {
			delete(st.Buckets, b)
		}
	}
}

// Settle is how long after an hour ends the reader must have caught up
// with the log before the hour's cells are final and may be published.
const Settle = time.Minute

// Publish builds traffic.json and the summary's three figures. apps lists
// the allowlisted apps in order. readOK is false when the log could not be
// read this run.
//
// Every published figure is a sum of published hour cells. A cell is one
// key's requests in one complete UTC hour that ended at least Settle before
// the reader last caught up with the log, so it never changes once
// published. An app's cell is published when it holds at least threshold
// requests; other's cell is the rest (every unpublished app cell and the
// unlisted hosts), published on the same rule; total's cell is the
// published app cells and the published other cell. The 24h view is the
// last 24 such hours, the 7d view the last 7 complete UTC days (each day a
// sum of that key's published hours), and the 1h view the last complete
// hour. So neither two snapshots nor two views of one snapshot can be
// subtracted to give a count below the threshold, and nothing of the
// incomplete hour is published.
func (st *State) Publish(apps []string, threshold int, configured, readOK bool, now time.Time) (snapshot.Traffic, [3]snapshot.Metric) {
	stamp := now.UTC().Format(time.RFC3339)
	tr := snapshot.Traffic{Schema: snapshot.Schema, Kind: snapshot.KindLive, GeneratedAt: stamp,
		Source: "proxy access log", Traffic: "organic", LowVolumeThreshold: threshold, SkippedLines: st.Skipped,
		Windows: []snapshot.TrafficWindow{}}
	gap := func(status, unit, reason string) snapshot.Metric {
		return snapshot.Gap(status, unit, "proxy access log", reason)
	}
	sumGap := func(status, reason string) [3]snapshot.Metric {
		return [3]snapshot.Metric{gap(status, "requests per second", reason), gap(status, "ms", reason), gap(status, "share", reason)}
	}
	if !configured {
		tr.Status, tr.Reason = snapshot.NotMeasured, "The collector on this server does not read the proxy's log."
		return tr, sumGap(snapshot.NotMeasured, tr.Reason)
	}
	if !readOK && st.LastRead == 0 {
		tr.Status, tr.Reason = snapshot.Unavailable, "The proxy's log could not be read."
		return tr, sumGap(snapshot.Unavailable, tr.Reason)
	}
	// The last final hour ends at asOf.
	asOf := time.Unix(st.CaughtUp, 0).Add(-Settle).UTC().Truncate(time.Hour)
	if st.CaughtUp == 0 || asOf.After(now) {
		asOf = time.Time{}
	}
	// Hour cells per key, from the five-minute buckets of final hours.
	raw := map[int64]map[string]*Agg{}
	for b, m := range st.Buckets {
		t := time.Unix(b, 0).UTC()
		if asOf.IsZero() || !t.Add(Bucket).After(asOf.Add(-Keep)) || t.Add(Bucket).After(asOf) {
			continue
		}
		h := t.Truncate(time.Hour).Unix()
		if raw[h] == nil {
			raw[h] = map[string]*Agg{}
		}
		for app, a := range m {
			if raw[h][app] == nil {
				raw[h][app] = &Agg{}
			}
			raw[h][app].add(a)
		}
	}
	cells := map[int64]map[string]*Agg{} // published cells only
	listedApp := map[string]bool{}
	for _, a := range apps {
		listedApp[a] = true
	}
	for h, m := range raw {
		pub := map[string]*Agg{}
		other, total := &Agg{}, &Agg{}
		for app, a := range m {
			if listedApp[app] && a.N >= threshold {
				pub[app] = a
				total.add(a)
			} else {
				other.add(a)
			}
		}
		if other.N >= threshold {
			pub[Other] = other
			total.add(other)
		}
		if total.N > 0 {
			pub["total"] = total
		}
		cells[h] = pub
	}
	if !asOf.IsZero() && asOf.Unix() > st.Final {
		st.Final = asOf.Unix()
	}
	if len(cells) == 0 {
		status, reason := snapshot.NotMeasured, "No complete hour of requests has been read yet."
		if st.Good == 0 && st.Skipped > 0 {
			status, reason = snapshot.Unavailable, "No line of the proxy's log was in the expected format."
		}
		if !readOK {
			status, reason = snapshot.Unavailable, "The proxy's log could not be read."
		}
		tr.Status, tr.Reason = status, reason
		return tr, sumGap(status, reason)
	}
	tr.Status = snapshot.Measured
	if !readOK {
		tr.Status, tr.Reason = snapshot.Unavailable, "The proxy's log could not be read on the last run; these figures end at the last good read."
	}
	measuredAt := asOf.Format(time.RFC3339)
	// sumOf adds key's published cells over [from, to) in steps of step,
	// giving the window's total and one point per step.
	sumOf := func(key string, from, to time.Time, step time.Duration) (*Agg, [][2]*float64) {
		win := &Agg{}
		var pts [][2]*float64
		for t := from; t.Before(to); t = t.Add(step) {
			p := &Agg{}
			for h := t; h.Before(t.Add(step)); h = h.Add(time.Hour) {
				if c := cells[h.Unix()][key]; c != nil {
					p.add(c)
				}
			}
			win.add(p)
			ts := float64(t.Unix())
			var v *float64
			if p.N >= threshold {
				n := float64(p.N)
				v = &n
			}
			pts = append(pts, [2]*float64{&ts, v})
		}
		return win, pts
	}
	type view struct {
		name       string
		from, to   time.Time
		step, span time.Duration
	}
	day := asOf.Truncate(24 * time.Hour)
	views := []view{
		{"1h", asOf.Add(-time.Hour), asOf, time.Hour, time.Hour},
		{"24h", asOf.Add(-24 * time.Hour), asOf, time.Hour, 24 * time.Hour},
		{"7d", day.Add(-7 * 24 * time.Hour), day, 24 * time.Hour, 7 * 24 * time.Hour},
	}
	var summary [3]snapshot.Metric
	for _, v := range views {
		win := snapshot.TrafficWindow{Name: v.name, From: v.from.Format(time.RFC3339), To: v.to.Format(time.RFC3339),
			StepSeconds: int(v.step.Seconds()), Apps: []snapshot.TrafficRow{}, Series: map[string][][2]*float64{}}
		for _, app := range apps {
			a, pts := sumOf(app, v.from, v.to, v.step)
			if a.N >= threshold {
				win.Apps = append(win.Apps, row(app, a, v.span, threshold, v.to.Format(time.RFC3339)))
				win.Series[app] = pts
			}
		}
		o, opts := sumOf(Other, v.from, v.to, v.step)
		win.Other = row(Other, o, v.span, threshold, v.to.Format(time.RFC3339))
		if o.N >= threshold {
			win.Series[Other] = opts
		}
		t, tpts := sumOf("total", v.from, v.to, v.step)
		win.Total = row("total", t, v.span, threshold, v.to.Format(time.RFC3339))
		win.Series["total"] = tpts
		tr.Windows = append(tr.Windows, win)
		if v.name == "1h" {
			summary = [3]snapshot.Metric{win.Total.RatePerMinute, win.Total.P95, win.Total.ErrorShare}
			if win.Total.Requests.Value != nil {
				summary[0] = snapshot.Measure(math.Round(*win.Total.Requests.Value/3600*10000)/10000, "requests per second", "proxy access log", measuredAt)
				summary[0].WindowSeconds = 3600
			} else {
				summary[0] = gap(snapshot.NotPublished, "requests per second", win.Total.Requests.Reason)
			}
		}
	}
	return tr, summary
}

func row(name string, a *Agg, span time.Duration, threshold int, at string) snapshot.TrafficRow {
	r := snapshot.TrafficRow{Name: name}
	few := func(unit string) snapshot.Metric {
		return snapshot.Gap(snapshot.NotPublished, unit, "proxy access log",
			"Too few requests were made in this window for the figure to be published.")
	}
	if a.N < threshold {
		r.Requests, r.RatePerMinute = few("requests"), few("requests per minute")
		r.ErrorShare, r.ClientErrorShare = few("share"), few("share")
		r.P50, r.P95, r.P99 = few("ms"), few("ms"), few("ms")
		return r
	}
	m := func(v float64, unit string) snapshot.Metric {
		x := snapshot.Measure(v, unit, "proxy access log", at)
		x.WindowSeconds = int(span.Seconds())
		return x
	}
	n := float64(a.N)
	r.Requests = m(n, "requests")
	r.RatePerMinute = m(math.Round(n/span.Minutes()*1000)/1000, "requests per minute")
	r.ErrorShare = m(math.Round(float64(a.E5)/n*10000)/10000, "share")
	r.ClientErrorShare = m(math.Round(float64(a.E4)/n*10000)/10000, "share")
	q := func(p float64) snapshot.Metric {
		need := int(math.Ceil(p * n))
		seen := 0
		for i, c := range a.Hist {
			seen += c
			if seen >= need {
				if i == len(Edges) {
					g := snapshot.Gap(snapshot.NotPublished, "ms", "proxy access log",
						"The figure is above the slowest bucket the collector counts, 10 seconds.")
					return g
				}
				return m(Edges[i], "ms")
			}
		}
		return few("ms")
	}
	r.P50, r.P95, r.P99 = q(0.50), q(0.95), q(0.99)
	return r
}
