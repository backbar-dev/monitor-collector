package sources

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

var now = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func tmp(t *testing.T, name, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	os.WriteFile(p, []byte(s), 0o644)
	return p
}

func TestXCCDFRefusals(t *testing.T) {
	cases := map[string]string{
		"not xml":         "hello",
		"no TestResult":   `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><Rule id="r"><title>t</title></Rule></Benchmark>`,
		"two results":     `<Benchmark><TestResult start-time="2026-12-06T10:00:00Z" end-time="2026-12-06T10:01:00Z"></TestResult><TestResult start-time="2026-12-06T10:00:00Z" end-time="2026-12-06T10:01:00Z"></TestResult></Benchmark>`,
		"future":          `<Benchmark><TestResult start-time="2027-12-06T10:00:00Z" end-time="2027-12-06T10:01:00Z"><rule-result idref="xccdf_org.ssgproject.content_rule_a"><result>pass</result></rule-result></TestResult></Benchmark>`,
		"backwards":       `<Benchmark><TestResult start-time="2026-12-06T10:02:00Z" end-time="2026-12-06T10:01:00Z"><rule-result idref="xccdf_org.ssgproject.content_rule_a"><result>pass</result></rule-result></TestResult></Benchmark>`,
		"no rules":        `<Benchmark><TestResult start-time="2026-12-06T10:00:00Z" end-time="2026-12-06T10:01:00Z"></TestResult></Benchmark>`,
		"foreign rule id": `<Benchmark><TestResult start-time="2026-12-06T10:00:00Z" end-time="2026-12-06T10:01:00Z"><rule-result idref="/etc/passwd"><result>pass</result></rule-result></TestResult></Benchmark>`,
	}
	for name, s := range cases {
		_, err := ParseXCCDF(XCCDFInput{Suite: "cis-host", ResultsPath: tmp(t, "results.xml", s), TargetClass: "live host"}, now)
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: want ErrMalformed, got %v", name, err)
		}
	}
	// An unknown result word is left out rather than guessed.
	run, err := ParseXCCDF(XCCDFInput{Suite: "cis-host", TargetClass: "live host", ResultsPath: tmp(t, "results.xml",
		`<Benchmark><TestResult start-time="2026-12-06T10:00:00Z" end-time="2026-12-06T10:01:00Z" test-system="cpe:/a:redhat:openscap:1.3.9 ; rm -rf"><rule-result idref="xccdf_org.ssgproject.content_rule_a"><result>pass</result></rule-result><rule-result idref="xccdf_org.ssgproject.content_rule_b"><result>maybe</result></rule-result></TestResult></Benchmark>`)}, now)
	if err != nil || len(run.Results) != 1 || run.Tool.Version != nil {
		t.Errorf("%+v %v", run, err)
	}
}

func TestDeploymentRefusals(t *testing.T) {
	for _, s := range []string{"yesterday /opt/deploy-releases/abc\n", "2026-12-05T01:00:00Z /opt/deploy-releases/not-a-sha\n"} {
		if _, err := ParseDeployments(tmp(t, "history", s), "", false, now); !errors.Is(err, ErrMalformed) {
			t.Errorf("history %q: %v", s, err)
		}
	}
	h := tmp(t, "history", "2026-12-05T01:00:00Z /opt/deploy-releases/1111111111111111111111111111111111111111\n")
	if _, err := ParseDeployments(h, tmp(t, "j", "not json\n"), false, now); !errors.Is(err, ErrMalformed) {
		t.Errorf("a journal that is not JSON was accepted: %v", err)
	}
	d, err := ParseDeployments(h, "", false, now)
	if err != nil || d.Deployments[0].Outcome != "outcome not collected" {
		t.Errorf("%+v %v", d, err)
	}
}

func TestOversizeRefused(t *testing.T) {
	p := tmp(t, "live-state.txt", string(make([]byte, MaxLiveStateBytes+1)))
	if _, err := ParseLiveState(p, "live host", now); !errors.Is(err, bounded.ErrTooLarge) {
		t.Errorf("want ErrTooLarge, got %v", err)
	}
}
