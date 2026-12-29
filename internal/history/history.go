// Package history keeps the collector's bounded time series between runs:
// raw samples for an hour, five-minute means for a day and hourly means for
// a week. It lives in the collector's private state folder.
package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Series names and their units. A series not listed here is never kept.
var Units = map[string]string{
	"memory_available_mib": "MiB",
	"swap_used_mib":        "MiB",
	"cpu_busy_share":       "share of all cores",
	"load_1m_per_core":     "load per core",
	"disk_used_share":      "share",
	"containers_running":   "containers",
}

// Tier is one resolution.
type Tier struct {
	Name string
	Step int64 // seconds
	Span int64 // seconds kept
	Mean bool
}

// Tiers are the three windows published.
var Tiers = []Tier{
	{"1h", 0, 3600, false}, // raw samples; step is the sample interval
	{"24h", 300, 86400, true},
	{"7d", 3600, 7 * 86400, true},
}

// Bucket is a mean in progress or done.
type Bucket struct {
	T     int64              `json:"t"`
	Sum   map[string]float64 `json:"sum"`
	Count map[string]int     `json:"n"`
}

// Sample is one raw reading.
type Sample struct {
	T      int64              `json:"t"`
	Values map[string]float64 `json:"v"`
}

// State is the persisted history, plus the CPU counters and cost from the
// previous run.
type State struct {
	Version  int                     `json:"version"`
	Raw      []Sample                `json:"raw"`
	Buckets  map[string][]Bucket     `json:"buckets"`
	CPUBusy  uint64                  `json:"cpu_busy"`
	CPUTotal uint64                  `json:"cpu_total"`
	CPUAt    int64                   `json:"cpu_at"`
	Cost     *snapshot.CollectorCost `json:"cost"`
	// The network counters of the last run, for the rate since then.
	NetReceived uint64 `json:"net_received,omitempty"`
	NetSent     uint64 `json:"net_sent,omitempty"`
	NetAt       int64  `json:"net_at,omitempty"`
}

const stateVersion = 1

// Load reads the state, starting afresh if it is missing, too large or
// unreadable: losing history is better than refusing to sample.
func Load(dir string) *State {
	s := &State{Version: stateVersion, Buckets: map[string][]Bucket{}}
	data, err := bounded.ReadFile(filepath.Join(dir, "history.json"), 4<<20)
	if err != nil {
		return s
	}
	var got State
	if json.Unmarshal(data, &got) != nil || got.Version != stateVersion {
		return s
	}
	if got.Buckets == nil {
		got.Buckets = map[string][]Bucket{}
	}
	return &got
}

// Save writes the state atomically.
func (s *State) Save(dir string) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".history.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "history.json"))
}

// Add records one sample, keeping only known series and finite values.
func (s *State) Add(t time.Time, values map[string]float64) {
	now := t.Unix()
	clean := map[string]float64{}
	for k, v := range values {
		if _, ok := Units[k]; ok && v == v && v < 1e12 && v > -1e12 {
			clean[k] = v
		}
	}
	s.Raw = append(s.Raw, Sample{T: now, Values: clean})
	for _, tier := range Tiers[1:] {
		start := now - now%tier.Step
		bs := s.Buckets[tier.Name]
		if len(bs) == 0 || bs[len(bs)-1].T != start {
			bs = append(bs, Bucket{T: start, Sum: map[string]float64{}, Count: map[string]int{}})
		}
		b := &bs[len(bs)-1]
		for k, v := range clean {
			b.Sum[k] += v
			b.Count[k]++
		}
		s.Buckets[tier.Name] = bs
	}
	s.trim(now)
}

func (s *State) trim(now int64) {
	cut := now - Tiers[0].Span
	i := sort.Search(len(s.Raw), func(i int) bool { return s.Raw[i].T > cut })
	s.Raw = s.Raw[i:]
	if len(s.Raw) > 400 {
		s.Raw = s.Raw[len(s.Raw)-400:]
	}
	for _, tier := range Tiers[1:] {
		bs := s.Buckets[tier.Name]
		cut := now - tier.Span
		j := sort.Search(len(bs), func(i int) bool { return bs[i].T > cut })
		bs = bs[j:]
		max := int(tier.Span/tier.Step) + 1
		if len(bs) > max {
			bs = bs[len(bs)-max:]
		}
		s.Buckets[tier.Name] = bs
	}
}

// Publish turns the state into history.json's windows.
func (s *State) Publish(interval int) []snapshot.Window {
	var out []snapshot.Window
	raw := snapshot.Window{Name: "1h", StepSeconds: interval, Aggregation: "sample", Series: map[string]snapshot.Series{}}
	for name, unit := range Units {
		ser := snapshot.Series{Unit: unit, Points: [][2]*float64{}}
		for _, smp := range s.Raw {
			t := float64(smp.T)
			var v *float64
			if x, ok := smp.Values[name]; ok {
				v = snapshot.F(round(x))
			}
			ser.Points = append(ser.Points, [2]*float64{&t, v})
		}
		raw.Series[name] = ser
	}
	out = append(out, raw)
	for _, tier := range Tiers[1:] {
		w := snapshot.Window{Name: tier.Name, StepSeconds: int(tier.Step), Aggregation: "mean", Series: map[string]snapshot.Series{}}
		for name, unit := range Units {
			ser := snapshot.Series{Unit: unit, Points: [][2]*float64{}}
			for _, b := range s.Buckets[tier.Name] {
				t := float64(b.T)
				var v *float64
				if n := b.Count[name]; n > 0 {
					v = snapshot.F(round(b.Sum[name] / float64(n)))
				}
				ser.Points = append(ser.Points, [2]*float64{&t, v})
			}
			w.Series[name] = ser
		}
		out = append(out, w)
	}
	return out
}

func round(v float64) float64 {
	if v < 0 {
		return -round(-v)
	}
	return float64(int64(v*1000+0.5)) / 1000
}
