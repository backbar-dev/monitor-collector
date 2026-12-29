package history

import (
	"os"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

func TestTiersStayBounded(t *testing.T) {
	s := Load(t.TempDir())
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 2*7*24*120; i++ { // two weeks at 30 s
		s.Add(start.Add(time.Duration(i)*30*time.Second), map[string]float64{"memory_available_mib": float64(i % 100), "not_a_series": 1})
	}
	if len(s.Raw) > 121 || len(s.Buckets["24h"]) > 289 || len(s.Buckets["7d"]) > 169 {
		t.Errorf("raw %d, 24h %d, 7d %d", len(s.Raw), len(s.Buckets["24h"]), len(s.Buckets["7d"]))
	}
	for _, smp := range s.Raw {
		if _, ok := smp.Values["not_a_series"]; ok {
			t.Fatal("an unknown series was kept")
		}
	}
	w := s.Publish(30)
	if len(w) != 3 || w[1].Aggregation != "mean" || w[1].StepSeconds != 300 {
		t.Errorf("%+v", w[1])
	}
}

func TestCorruptStateStartsAfresh(t *testing.T) {
	dir := t.TempDir()
	s := Load(dir)
	s.Add(time.Now(), map[string]float64{"cpu_busy_share": 0.5})
	s.Save(dir)
	if len(Load(dir).Raw) != 1 {
		t.Fatal("state did not round-trip")
	}
	if err := writeFile(dir+"/history.json", "{not json"); err != nil {
		t.Fatal(err)
	}
	if len(Load(dir).Raw) != 0 {
		t.Error("corrupt state was used")
	}
}

func writeFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o600) }

// Two runs with one completion time: the one collected later is newest.
func TestRunsTieBreakOnCollection(t *testing.T) {
	a, err := OpenArchive(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	done := "2026-12-06T10:31:05Z"
	for _, r := range []struct{ id, collected string }{
		{"cis-host-2026-12-06T10-31-05Z-aaaaaa", "2026-12-06T21:43:00Z"},
		{"cis-host-2026-12-06T10-31-05Z-111111", "2026-12-06T21:43:30Z"},
	} {
		run := &snapshot.Run{Schema: snapshot.Schema, Kind: snapshot.KindAssuranceRun, RunID: r.id, Suite: "cis-host",
			Completed: &done, Collected: r.collected, Outcome: snapshot.OutcomeCompleted}
		if err := a.Put(run); err != nil {
			t.Fatal(err)
		}
	}
	runs := a.Entries("cis-host", time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC))
	if len(runs) != 2 || runs[0].RunID != "cis-host-2026-12-06T10-31-05Z-111111" {
		t.Errorf("newest is %s", runs[0].RunID)
	}
}
