package collect

// Reviewer tests for differencing (round 2, section 1, consequences a-c).
// A threshold hides a small count only if no published figure, alone or
// subtracted from another, gives it back. Here a day and a half of live
// traffic, with quiet apps and quiet hours, is logged as it happens and
// sampled at many moments, including the first minute after each hour.
// Every snapshot must hold the within-snapshot rules (rvTrafficConsistency),
// every published hour cell must equal an oracle computed from the
// requests, and between consecutive snapshots a published point never
// changes, so the difference of any row is a sum of published cells.

import (
	"encoding/json"
	"math"
	"sort"
	"testing"
	"time"
)

type rvReq struct {
	at   time.Time
	line string
}

// rvSimCounts is the requests per app in the hour starting at h.
func rvSimCounts(i int) map[string]int {
	return map[string]int{
		"monitor":  []int{25, 3, 12, 0, 9, 40, 10, 1}[i%8],
		"bookings": []int{1, 0, 2, 0, 1}[i%5],
		"website":  map[int]int{0: 11, 3: 4}[i%6],
		"unlisted": map[bool]int{true: 7, false: 1}[i%4 == 0],
	}
}

var rvSimHost = map[string]string{"monitor": "monitor.example.org", "bookings": "bookings.example.org",
	"website": "www.example.org", "unlisted": "staff-only-portal.example.net"}

var rvSimStart = time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

func rvSimRequests(hours int) []rvReq {
	var reqs []rvReq
	offset := map[string]time.Duration{"monitor": 3 * time.Minute, "bookings": 31 * time.Minute,
		"website": 35 * time.Minute, "unlisted": 50 * time.Minute}
	for i := 0; i < hours; i++ {
		h := rvSimStart.Add(time.Duration(i) * time.Hour)
		for app, n := range rvSimCounts(i) {
			status, dur := 200, 0.003
			if app != "monitor" {
				status, dur = 500, 2.5
			}
			for k := 0; k < n; k++ {
				at := h.Add(offset[app] + time.Duration(k)*20*time.Second)
				reqs = append(reqs, rvReq{at, rvCaddyLine(at, rvSimHost[app], status, dur)})
			}
		}
	}
	sort.SliceStable(reqs, func(i, j int) bool { return reqs[i].at.Before(reqs[j].at) })
	return reqs
}

// rvSimCells is the oracle: each key's published cell for the hour index i,
// or nil when the cell is not published.
func rvSimCells(i int, threshold int) map[string]*float64 {
	c := rvSimCounts(i)
	cells := map[string]*float64{}
	other, total := 0, 0
	for _, app := range []string{"monitor", "bookings", "website"} {
		if c[app] >= threshold {
			v := float64(c[app])
			cells[app] = &v
			total += c[app]
		} else {
			other += c[app]
		}
	}
	other += c["unlisted"]
	if other >= threshold {
		v := float64(other)
		cells["other"] = &v
		total += other
	}
	if total >= threshold {
		v := float64(total)
		cells["total"] = &v
	}
	return cells
}

func TestReviewerTrafficDifferencing(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	const hours = 54 // 6 December 00:00 to 8 December 06:00
	reqs := rvSimRequests(hours)
	written := 0
	type snap map[string]map[string]map[int64]*float64 // window, key, ts
	var prev snap
	var prevRows map[string]map[string]float64
	end := rvSimStart.Add(hours * time.Hour)
	var lastOut string
	var lastNow time.Time
	for h := fixedNow; h.Before(end); h = h.Add(time.Hour) {
		for _, off := range []time.Duration{30 * time.Second, 90 * time.Second, 30 * time.Minute} {
			now := h.Add(off)
			var chunk []byte
			for written < len(reqs) && !reqs[written].at.After(now) {
				chunk = append(chunk, reqs[written].line...)
				written++
			}
			if len(chunk) > 0 {
				rvAppend(t, log, string(chunk))
			}
			out := rvRun(t, cfg, now)
			tr := rvDoc(t, out, "traffic.json")
			rvTrafficConsistency(t, tr, 10, now)
			cur := snap{}
			rows := map[string]map[string]float64{}
			for _, wv := range rvList(tr["windows"]) {
				w := rvObj(wv)
				wn := rvStr(w["name"])
				cur[wn] = map[string]map[int64]*float64{}
				rows[wn] = map[string]float64{}
				for key := range rvObj(w["series"]) {
					cur[wn][key] = rvSeries(w, key)
				}
				for name, r := range rvRows(w) {
					rows[wn][name] = rvRequests(r)
				}
				rows[wn]["other"] = rvRequests(rvObj(w["other"]))
				rows[wn]["total"] = rvRequests(rvObj(w["total"]))
			}
			// (a) A published point never changes in a later snapshot, and a
			// row's change is exactly the points that entered and left it.
			if prev != nil {
				for wn, keys := range prev {
					for key, pts := range keys {
						for ts, v := range pts {
							if v == nil {
								continue
							}
							if nv, ok := cur[wn][key][ts]; ok && (nv == nil || *nv != *v) {
								t.Errorf("%s %s %s: the point at %d changed from %v to %v", now.Format(time.RFC3339), wn, key, ts, *v, nv)
							}
						}
					}
					for key, before := range prevRows[wn] {
						after, ok := rows[wn][key]
						if !ok || before < 0 || after < 0 {
							continue
						}
						entered, left := 0.0, 0.0
						for ts, v := range cur[wn][key] {
							if _, was := prev[wn][key][ts]; v != nil && (!was || prev[wn][key][ts] == nil) {
								entered += *v
							}
						}
						for ts, v := range prev[wn][key] {
							if nv := cur[wn][key][ts]; v != nil && nv == nil {
								left += *v
							}
						}
						if after-before != entered-left {
							t.Errorf("%s %s %s: the row moved by %v, the points that entered and left by %v",
								now.Format(time.RFC3339), wn, key, after-before, entered-left)
						}
					}
				}
			}
			// The summary is the last complete hour's total.
			sum := rvDoc(t, out, "summary.json")
			if v, _ := rvMetric(sum["request_rate"]); v != nil {
				if t1 := rows["1h"]["total"]; t1 < 0 || math.Abs(*v-t1/3600) > 1e-4 {
					t.Errorf("%s: summary request_rate %v is not the 1h total %v per second", now.Format(time.RFC3339), *v, t1)
				}
			}
			prev, prevRows = cur, rows
			lastOut, lastNow = out, now
		}
	}

	// The oracle: every hour in the final 24h view holds exactly the
	// published cells, and the 7d day points are sums of them.
	tr := rvDoc(t, lastOut, "traffic.json")
	w := rvWindow(t, tr, "24h")
	hourEnd := lastNow.Truncate(time.Hour)
	enc := func(v *float64) string { b, _ := json.Marshal(v); return string(b) }
	for i := 0; i < hours; i++ {
		h := rvSimStart.Add(time.Duration(i) * time.Hour)
		if h.Before(hourEnd.Add(-24*time.Hour)) || !h.Before(hourEnd) {
			continue
		}
		want := rvSimCells(i, 10)
		for _, key := range []string{"monitor", "bookings", "website", "other", "total"} {
			got := rvSeries(w, key)[h.Unix()]
			if enc(got) != enc(want[key]) {
				t.Errorf("24h %s at %s = %s, want %s", key, h.Format(time.RFC3339), enc(got), enc(want[key]))
			}
		}
	}
	d := rvWindow(t, tr, "7d")
	for day := 0; day < 2; day++ {
		start := rvSimStart.Add(time.Duration(day) * 24 * time.Hour)
		for _, key := range []string{"monitor", "bookings", "website", "other", "total"} {
			s := 0.0
			for i := day * 24; i < day*24+24; i++ {
				if v := rvSimCells(i, 10)[key]; v != nil {
					s += *v
				}
			}
			var want *float64
			if s >= 10 {
				want = &s
			}
			if got := rvSeries(d, key)[start.Unix()]; enc(got) != enc(want) {
				t.Errorf("7d %s on %s = %s, want %s (the sum of its published hour cells)",
					key, start.Format("2006-01-02"), enc(got), enc(want))
			}
		}
	}
	// bookings never has a published cell, so it is never named.
	if rvRows(w)["bookings"] != nil || rvRows(d)["bookings"] != nil {
		t.Errorf("bookings is listed although none of its hours reached the threshold")
	}
}
