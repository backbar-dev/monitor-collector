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
