package sources

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

func TestLynisNeedsAFinishedReportAndSkippedIsNotPassed(t *testing.T) {
	p := filepath.Join(t.TempDir(), LynisReport)
	report := "lynis_version=3.0.9\nhardening_index=61\ntests_executed=AAAA-0001|AAAA-0002|\ntests_skipped=AAAA-0003|\n" +
		"suggestion[]=AAAA-0002|Do this|-|-|\nsuggestion[]=AAAA-0003|Do that|-|-|\n"
	parse := func(text string) (*snapshot.Run, error) {
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return ParseLynis(p, "test", time.Now())
	}
	for _, end := range []string{"", "finish=false\n"} {
		if _, err := parse(report + end); !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v", end, err)
		}
	}
	run, err := parse(report + "finish=true\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range run.Results {
		if want := map[string]string{"AAAA-0001": snapshot.Pass, "AAAA-0002": snapshot.Pass, "AAAA-0003": snapshot.NotApplicable}[r.ID]; r.Result != want {
			t.Errorf("%s: %s", r.ID, r.Result)
		}
	}
	if run.Counts.Pass != 2 || run.Counts.NotApplicable != 1 {
		t.Errorf("%+v", run.Counts)
	}
}
