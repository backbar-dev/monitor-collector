package collect

import (
	"os"
	"testing"
	"time"
)

// A newest snapshot without traffic views (here, a run with the log not
// configured) must not hide an hour an older kept snapshot published: after
// the state is lost, the hour is never published again with another count.
func TestResumeReadsEveryKeptSnapshot(t *testing.T) {
	cfg, log := rvTrafficConfig(t)
	h10 := fixedNow.Add(-2 * time.Hour)
	early := rvLines(h10.Add(10*time.Minute), 5, "monitor.example.org", 200, 0.003)
	late := rvLines(h10.Add(40*time.Minute), 20, "monitor.example.org", 200, 0.003)
	rvAppend(t, log, early+late)
	out := rvRun(t, cfg, fixedNow.Add(-58*time.Minute)) // 11:02, hour 10:00 final
	if got := rvRow1h(t, out, "monitor"); got != 25 {
		t.Fatalf("hour 10:00 = %v, want 25", got)
	}
	// A run with no log configured: the newest snapshot has no views.
	cfg.Sources.CaddyAccessLog = ""
	out = rvRun(t, cfg, fixedNow.Add(-57*time.Minute))
	if n := len(rvList(rvDoc(t, out, "traffic.json")["windows"])); n != 0 {
		t.Fatalf("the newest snapshot has %d views, want none", n)
	}
	// The log is rotated, the state is lost, and the log comes back.
	os.WriteFile(log+".1", []byte(early), 0o644)
	os.WriteFile(log, []byte(late), 0o644)
	os.RemoveAll(cfg.StateDir)
	cfg.Sources.CaddyAccessLog = log
	for _, at := range []time.Duration{-56 * time.Minute, 2 * time.Minute} {
		now := fixedNow.Add(at)
		tr := rvDoc(t, rvRun(t, cfg, now), "traffic.json")
		for _, wv := range rvList(tr["windows"]) {
			w := rvObj(wv)
			if v := rvSeries(w, "monitor")[h10.Unix()]; v != nil && *v != 25 {
				t.Errorf("%s at %s: hour 10:00 is published again as %v, not 25", w["name"], now.Format(time.RFC3339), *v)
			}
		}
	}
}
