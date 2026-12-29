package sources

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The records in testdata/deploy-records were written by Machine's deploy
// engine itself, one for each way a deploy ended.
func TestTheEnginesRecordDecidesTheOutcome(t *testing.T) {
	for name, want := range map[string]string{
		"committed":   "live, probes passed",
		"rolled-back": "rolled back",
		"hook-failed": "the deploy did not finish",
		"external":    "live, probes failed",
	} {
		files, _ := filepath.Glob("../../testdata/deploy-records/" + name + "/journal/*.json")
		data, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		var r deployRecord
		if err := json.Unmarshal(data, &r); err != nil || !r.Switched {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
		dir := t.TempDir()
		_ = os.Mkdir(filepath.Join(dir, "journal"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "journal", filepath.Base(files[0])), data, 0o600)
		at := r.Started.Truncate(time.Second)
		history, journal := filepath.Join(dir, "history"), filepath.Join(dir, "log.json")
		_ = os.WriteFile(history, []byte(at.Format(time.RFC3339)+" /opt/deploy-releases/"+r.NewHead+"\n"), 0o600)
		// The log's own success line does not overrule the record.
		_ = os.WriteFile(journal, []byte(logLine(at.Add(time.Second), "vps-deploy-probes: 4 site(s) answered as their access rules declare.")), 0o600)
		d, err := ParseDeployments(history, journal, false, r.Updated)
		if err != nil || d.Deployments[0].Outcome != want {
			t.Errorf("%s: %+v %v", name, d, err)
		}
		if n := d.Deployments[0].SitesAnswered; (n != nil) != (name == "committed") {
			t.Errorf("%s: sites answered %v", name, n)
		}
	}
}

func logLine(at time.Time, msg string) string {
	return fmt.Sprintf(`{"__REALTIME_TIMESTAMP":"%d","MESSAGE":%q}`+"\n", at.UnixMicro(), msg)
}

// A release that was replaced at once does not get the success of the one
// that replaced it.
func TestALaterSuccessIsNotAnEarlierReleases(t *testing.T) {
	at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	h := tmp(t, "history", "2026-12-06T10:00:00Z /opt/deploy-releases/"+rel('b')+"\n2026-12-06T10:01:00Z /opt/deploy-releases/"+rel('a')+"\n")
	good := "vps-deploy-probes: 4 site(s) answered as their access rules declare."
	d, err := ParseDeployments(h, tmp(t, "log", logLine(at.Add(80*time.Second), good)), false, at.Add(time.Hour))
	if err != nil || d.Deployments[0].Outcome != "live, probes passed" || d.Deployments[1].Outcome != "outcome not recorded" || d.Deployments[1].SitesAnswered != nil {
		t.Fatalf("%+v %v", d, err)
	}
	back := "vps-deployd: Deploy probes failed; the deploy changed no hook and no data the previous release cannot read; rolling back to the previous release aaaaaaa."
	d, _ = ParseDeployments(h, tmp(t, "log", logLine(at.Add(59*time.Second), back)+logLine(at.Add(80*time.Second), good)), false, at.Add(time.Hour))
	if d.Deployments[1].Outcome != "rolled back" {
		t.Fatalf("%+v", d.Deployments[1])
	}
}

func rel(c byte) string {
	b := make([]byte, 40)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

// A deploy whose record cannot be read is never shown by what the log says of
// an earlier step, and old records do not crowd out the newest.
func TestARecordThatCannotBeReadHidesNoFailure(t *testing.T) {
	files, _ := filepath.Glob("../../testdata/deploy-records/external/journal/*.json")
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var r deployRecord
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	at := r.Started.Truncate(time.Second)
	name := filepath.Base(files[0])
	outcome := func(prepare func(journal string)) string {
		dir := t.TempDir()
		journal := filepath.Join(dir, "journal")
		_ = os.Mkdir(journal, 0o755)
		prepare(journal)
		history, log := filepath.Join(dir, "history"), filepath.Join(dir, "log.json")
		_ = os.WriteFile(history, []byte(at.Format(time.RFC3339)+" /opt/deploy-releases/"+r.NewHead+"\n"), 0o600)
		_ = os.WriteFile(log, []byte(logLine(at.Add(time.Second), "vps-deploy-probes: 4 site(s) answered as their access rules declare.")), 0o600)
		d, err := ParseDeployments(history, log, false, r.Updated)
		if err != nil {
			t.Fatal(err)
		}
		if d.Deployments[0].Outcome != "live, probes passed" && d.Deployments[0].SitesAnswered != nil {
			t.Error("sites answered without a success")
		}
		return d.Deployments[0].Outcome
	}
	write := func(journal, name, text string) { _ = os.WriteFile(filepath.Join(journal, name), []byte(text), 0o600) }
	stamp := func(at time.Time) string { return at.UTC().Format("20060102T150405Z") + "-0a1b2c3d.json" }
	many := func(journal string, from time.Time) {
		for i := range maxDeployRecords + 10 {
			write(journal, stamp(from.Add(time.Duration(i)*time.Minute)), `{"state":"skipped","started":"`+from.Add(time.Duration(i)*time.Minute).Format(time.RFC3339)+`"}`)
		}
	}
	for what, x := range map[string]struct {
		prepare func(string)
		want    string
	}{
		"no records":                             {func(string) {}, "live, probes passed"},
		"cut short":                              {func(j string) { write(j, name, string(data[:len(data)/2])) }, "outcome not recorded"},
		"empty":                                  {func(j string) { write(j, name, "") }, "outcome not recorded"},
		"not a record":                           {func(j string) { write(j, name, "{}") }, "outcome not recorded"},
		"a folder":                               {func(j string) { _ = os.Mkdir(filepath.Join(j, name), 0o755) }, "outcome not recorded"},
		"an older one is damaged":                {func(j string) { write(j, name, string(data)); write(j, stamp(at.Add(-time.Hour)), "{") }, "live, probes failed"},
		"a later one is damaged":                 {func(j string) { write(j, name, string(data)); write(j, stamp(at.Add(time.Hour)), "{") }, "live, probes failed"},
		"many older ones":                        {func(j string) { write(j, name, string(data)); many(j, at.Add(-30*24*time.Hour)) }, "live, probes failed"},
		"so many later ones that it is not read": {func(j string) { write(j, name, string(data)); many(j, at.Add(time.Hour)) }, "outcome not recorded"},
	} {
		if got := outcome(x.prepare); got != x.want {
			t.Errorf("%s: %q, want %q", what, got, x.want)
		}
	}
}

// Without a record, the log alone says how a rollback ended.
func TestARollbackInTheLogSaysHowItEnded(t *testing.T) {
	at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	h := tmp(t, "history", "2026-12-06T10:00:00Z /opt/deploy-releases/"+rel('b')+"\n")
	failed := "vps-deploy-probes: 1 probe(s) failed:"
	back := "vps-deployd: Deploy probes failed; the deploy changed no hook and no data the previous release cannot read; rolling back to the previous release aaaaaaa."
	good := "vps-deploy-probes: 4 site(s) answered as their access rules declare."
	for _, x := range []struct {
		want  string
		lines []string
	}{
		{"rolled back", []string{failed, back, good}},
		{"rolled back, probes failed", []string{failed, back, failed}},
		{"the deploy did not finish", []string{failed, back, "vps-deployd: the rollback to aaaaaaa did not come up."}},
		{"the deploy did not finish", []string{failed, back, "vps-deployd: the switch back to aaaaaaa failed; bbbbbbb is still live."}},
		{"outcome not recorded", []string{failed}},
	} {
		log := ""
		for i, l := range x.lines {
			log += logLine(at.Add(time.Duration(i+1)*time.Second), l)
		}
		d, err := ParseDeployments(h, tmp(t, "log", log), false, at.Add(time.Hour))
		if err != nil || d.Deployments[0].Outcome != x.want || d.Deployments[0].SitesAnswered != nil {
			t.Errorf("%q: %+v %v", x.lines, d.Deployments[0], err)
		}
	}
}

// Only a run that ended by itself says that the containers did not start. One
// that was cut short, or that needs a person, leaves it open.
func TestWhatIsKnownOfADeployThatStopped(t *testing.T) {
	for _, x := range []struct {
		r    deployRecord
		want string
	}{
		{deployRecord{State: "failed", HooksRun: true, ExitCode: 8}, "containers did not start"},
		{deployRecord{State: "failed", ExitCode: 1}, "the deploy did not finish"},
		{deployRecord{State: "interrupted", HooksRun: true}, "the deploy did not finish"},
		{deployRecord{State: "needs-attention", HooksRun: true, StackUp: true, ExitCode: 1}, "the deploy did not finish"},
		{deployRecord{State: "verify", HooksRun: true, StackUp: true}, "outcome not recorded"},
	} {
		if got := x.r.outcome(); got != x.want {
			t.Errorf("%+v: %q, want %q", x.r, got, x.want)
		}
	}
}
