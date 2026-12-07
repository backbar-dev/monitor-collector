package collect

// Reviewer test for #2: the resume after lost state reads the latest window
// end across the kept snapshots. Snapshot folders are named by time, so
// os.ReadDir lists the oldest first; a cap on how many are read must keep
// the newest, never the oldest. keep_snapshots has no upper bound, and stray
// entries in snapshots/ must not use up the cap either.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReviewerResumeKeepsTheNewestSnapshots(t *testing.T) {
	out := t.TempDir()
	snaps := filepath.Join(out, "snapshots")
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	newest := base.Add(149 * time.Hour)
	for i := 0; i < 150; i++ {
		at := base.Add(time.Duration(i) * time.Hour)
		dir := filepath.Join(snaps, at.Format("2006-01-02T15-04-05Z"))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		body := `{"windows":[]}`
		if i == 149 {
			body = `{"windows":[{"name":"24h","to":"` + newest.Format(time.RFC3339) + `"}]}`
		} else if i < 10 {
			body = `{"windows":[{"name":"24h","to":"` + at.Format(time.RFC3339) + `"}]}`
		}
		os.WriteFile(filepath.Join(dir, "traffic.json"), []byte(body), 0o644)
	}
	// Stray entries that sort before the snapshots.
	for _, name := range []string{".tmp-1", ".tmp-2", "0000-stray"} {
		os.MkdirAll(filepath.Join(snaps, name), 0o755)
	}
	end, ok := publishedTrafficEnd(out)
	if !ok || !end.Equal(newest) {
		t.Errorf("resume end = %v (%v), want the newest snapshot's %v", end, ok, newest)
	}
}
