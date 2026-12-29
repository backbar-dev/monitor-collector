// Package sources turns the scaffold's raw evidence files into public runs.
// Each parser reads only the fields it names; everything else in the source
// (scanner messages, target names and addresses, paths, settings found) is
// skipped and never held in a published structure.
package sources

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Limits on the scan's inputs.
const (
	MaxXCCDFBytes  = 64 << 20
	MaxTSVBytes    = 2 << 20
	MaxRules       = 5000
	MaxTitleLength = 200
)

// ErrMalformed marks input that did not parse as the format expected.
var ErrMalformed = errors.New("malformed input")

var (
	ruleIDRe   = regexp.MustCompile(`^xccdf_org\.ssgproject\.content_rule_([a-z0-9_-]{1,120})$`)
	versionRe  = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~-]{0,30}$`)
	oscapCPERe = regexp.MustCompile(`^cpe:/a:redhat:openscap:([0-9][0-9.]{0,20})$`)
	shaRe      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sectionRe  = regexp.MustCompile(`^[0-9]{1,2}(?:\.[0-9]{1,2}){1,5}$`)
	anchorRe   = regexp.MustCompile(`^[a-z0-9-]{1,100}$`)
)

// XCCDFInput names the files for one scan.
type XCCDFInput struct {
	Suite           string
	ResultsPath     string
	TargetClass     string
	ExpectedPath    string
	TailoringPath   string
	RuleMapPath     string
	ExceptionGroups string
	SiteApplied     string
	Arch            string
	// Texts are the suite's catalogue, or nil. What it lists as left out has
	// no result.
	Texts *snapshot.CheckCatalogue
}

type xccdfParse struct {
	titles   map[string]string
	severity map[string]string
	sections map[string]string
	results  map[string]string
	order    []string
	start    string
	end      string
	tool     string
	benchVer string
}

// ParseXCCDF reads an OpenSCAP results file, as written by `oscap xccdf eval
// --results`, and returns the public run. now is the collection time.
func ParseXCCDF(in XCCDFInput, now time.Time) (*snapshot.Run, error) {
	f, err := bounded.Open(in.ResultsPath, MaxXCCDFBytes)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	p, err := parseXCCDF(io.TeeReader(bounded.Reader(f, MaxXCCDFBytes), h))
	if err != nil {
		return nil, err
	}
	// Finish hashing anything after the last element read.
	if _, err := io.Copy(io.Discard, io.TeeReader(f, h)); err != nil {
		return nil, err
	}
	sum := hex.EncodeToString(h.Sum(nil))

	end, err := time.Parse(time.RFC3339, p.end)
	if err != nil {
		return nil, fmt.Errorf("%w: the scan has no end time", ErrMalformed)
	}
	start, err := time.Parse(time.RFC3339, p.start)
	if err != nil {
		return nil, fmt.Errorf("%w: the scan has no start time", ErrMalformed)
	}
	if end.Before(start) || end.After(now.Add(10*time.Minute)) {
		return nil, fmt.Errorf("%w: the scan's times are out of order or in the future", ErrMalformed)
	}

	expected, notes, err := readExpected(in.ExpectedPath, in.Arch)
	if err != nil {
		return nil, err
	}
	excepted, err := readRuleMap(in.RuleMapPath, in.ExceptionGroups)
	if err != nil {
		return nil, err
	}

	run := &snapshot.Run{
		Schema:       snapshot.Schema,
		Kind:         snapshot.KindAssuranceRun,
		Suite:        in.Suite,
		Tool:         snapshot.Tool{Name: "openscap"},
		TargetClass:  in.TargetClass,
		Component:    snapshot.Component{Name: "machine"},
		Started:      snapshot.S(start.UTC().Format(time.RFC3339)),
		Completed:    snapshot.S(end.UTC().Format(time.RFC3339)),
		Collected:    now.UTC().Format(time.RFC3339),
		Outcome:      snapshot.OutcomeCompleted,
		SourceSHA256: sum,
		Withheld:     "Scanner messages, target names and addresses, paths and settings found are kept on the host for operators.",
	}
	if p.tool != "" {
		run.Tool.Version = snapshot.S(p.tool)
	}
	bench := &snapshot.Benchmark{Name: "CIS Ubuntu 24.04 Level 2 Server (ComplianceAsCode)"}
	if p.benchVer != "" {
		bench.Content = snapshot.S("ssg " + p.benchVer)
	}
	match := true
	known := false
	if in.TailoringPath != "" {
		if st, err := os.Stat(in.TailoringPath); err == nil {
			known = true
			if st.ModTime().After(start) {
				// The tailoring changed after the scan began, so the scan may
				// not have used the file hashed now.
				match = false
			} else if sum, err := fileSHA(in.TailoringPath, 8<<20); err == nil {
				bench.TailoringSHA256 = snapshot.S(sum)
			}
		}
	}
	run.Benchmark = bench
	if in.SiteApplied != "" {
		if data, err := bounded.ReadFile(in.SiteApplied, 128); err == nil {
			c := strings.TrimSpace(string(data))
			if shaRe.MatchString(c) {
				run.Component.Commit = snapshot.S(c)
			}
			if st, err := os.Stat(in.SiteApplied); err == nil {
				known = true
				if st.ModTime().After(start) {
					match = false
				}
			}
		}
	}
	if known {
		run.DeployedMatch = snapshot.B(match)
	}

	for _, full := range p.order {
		m := ruleIDRe.FindStringSubmatch(full)
		if m == nil {
			continue
		}
		short := m[1]
		raw := p.results[full]
		cat, ok := category(raw)
		res := snapshot.Result{ID: full, Title: p.titles[full]}
		if s := p.severity[full]; s == "low" || s == "medium" || s == "high" {
			res.Severity = snapshot.S(s)
		}
		if s := p.sections[full]; sectionRe.MatchString(s) {
			res.Section = snapshot.S(s)
		}
		if in.Texts.Without(full) && (raw == "notselected" || raw == "notchecked") {
			continue // the catalogue lists it with its reason
		}
		if ex, isEx := excepted[short]; isEx && (raw == "notselected" || raw == "notchecked") {
			res.Result = snapshot.AcceptedException
			res.Underlying = snapshot.NotChecked
			res.Exception = ex
		} else if !ok {
			continue // a rule outside the profile, not an exception
		} else if want, has := expected[short]; has && (cat == snapshot.Fail || cat == snapshot.Error) && want == cat {
			res.Result = snapshot.AcceptedException
			res.Underlying = cat
			res.Exception = &snapshot.Exception{Register: "expected-results", Title: "Expected by the scaffold's results register", Reason: notes[short],
				URL: snapshot.S(registerURL + "ansible/cis/expected-results.tsv")}
		} else {
			res.Result = cat
		}
		run.Counts.Add(res.Result)
		run.Results = append(run.Results, res)
	}
	if len(run.Results) == 0 {
		return nil, fmt.Errorf("%w: no rule results", ErrMalformed)
	}
	c := run.Counts
	run.Score = &snapshot.Score{
		Numerator:   c.Pass,
		Denominator: c.Pass + c.Fail + c.Error,
		Excluded:    "Rules that do not apply, rules not checked and accepted exceptions are left out of both numbers, and are listed with their results.",
	}
	run.RunID = RunID(in.Suite, end, sum)
	return run, nil
}

// category maps an XCCDF result to a public category. notselected is not a
// result: the rule is outside the profile.
func category(r string) (string, bool) {
	switch r {
	case "pass", "fixed":
		return snapshot.Pass, true
	case "fail":
		return snapshot.Fail, true
	case "error", "unknown":
		return snapshot.Error, true
	case "notapplicable":
		return snapshot.NotApplicable, true
	case "notchecked", "informational":
		return snapshot.NotChecked, true
	}
	return "", false
}

func parseXCCDF(r io.Reader) (*xccdfParse, error) {
	p := &xccdfParse{titles: map[string]string{}, results: map[string]string{}, severity: map[string]string{}, sections: map[string]string{}}
	dec := xml.NewDecoder(r)
	dec.Strict = true
	var (
		ruleID      string // inside a Rule, its id
		depthInRule int
		inTitle     bool
		inSection   bool
		sectionBuf  strings.Builder
		titleBuf    strings.Builder
		inTest      bool
		resultFor   string
		inResult    bool
		resultBuf   strings.Builder
	)
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, bounded.ErrTooLarge) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			switch {
			case name == "Rule" && !inTest:
				ruleID = attr(t, "id")
				depthInRule = 0
				p.severity[ruleID] = attr(t, "severity")
				if len(p.titles) >= MaxRules*2 {
					return nil, fmt.Errorf("%w: too many rules", ErrMalformed)
				}
			case ruleID != "":
				depthInRule++
				if name == "title" && depthInRule == 1 {
					inTitle = true
					titleBuf.Reset()
				}
				// The first reference to the CIS benchmark is the rule's section.
				if name == "reference" && depthInRule == 1 && p.sections[ruleID] == "" &&
					strings.HasPrefix(attr(t, "href"), "https://www.cisecurity.org/benchmark/") {
					inSection = true
					sectionBuf.Reset()
				}
			case name == "TestResult":
				if inTest || p.end != "" {
					return nil, fmt.Errorf("%w: more than one TestResult", ErrMalformed)
				}
				inTest = true
				p.start = attr(t, "start-time")
				p.end = attr(t, "end-time")
				if v := attr(t, "version"); versionRe.MatchString(v) {
					p.benchVer = v
				}
				if m := oscapCPERe.FindStringSubmatch(attr(t, "test-system")); m != nil {
					p.tool = m[1]
				}
			case inTest && name == "rule-result":
				resultFor = attr(t, "idref")
			case inTest && resultFor != "" && name == "result":
				inResult = true
				resultBuf.Reset()
			}
		case xml.CharData:
			if inTitle && titleBuf.Len() < 4*MaxTitleLength {
				titleBuf.Write(t)
			}
			if inSection && sectionBuf.Len() < 32 {
				sectionBuf.Write(t)
			}
			if inResult && resultBuf.Len() < 32 {
				resultBuf.Write(t)
			}
		case xml.EndElement:
			name := t.Name.Local
			switch {
			case ruleID != "" && name == "Rule" && depthInRule == 0:
				ruleID = ""
			case ruleID != "":
				if name == "title" && inTitle {
					p.titles[ruleID] = cleanTitle(titleBuf.String())
					inTitle = false
				}
				if name == "reference" && inSection {
					p.sections[ruleID] = strings.TrimSpace(sectionBuf.String())
					inSection = false
				}
				depthInRule--
			case inTest && name == "result" && inResult:
				inResult = false
				if _, dup := p.results[resultFor]; !dup {
					if len(p.order) >= MaxRules {
						return nil, fmt.Errorf("%w: too many rule results", ErrMalformed)
					}
					p.order = append(p.order, resultFor)
				}
				p.results[resultFor] = strings.TrimSpace(resultBuf.String())
			case inTest && name == "rule-result":
				resultFor = ""
			case name == "TestResult":
				inTest = false
			}
		}
	}
	if p.end == "" {
		return nil, fmt.Errorf("%w: no TestResult", ErrMalformed)
	}
	return p, nil
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

var spaceRe = regexp.MustCompile(`\s+`)

// cleanTitle collapses whitespace and keeps printable text only.
func cleanTitle(s string) string {
	s = strings.TrimSpace(spaceRe.ReplaceAllString(s, " "))
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	s = b.String()
	if len(s) > MaxTitleLength {
		s = s[:MaxTitleLength]
	}
	return s
}

// readExpected reads expected-results.tsv: rule, result, architecture[, note].
// It returns the expected public category per short rule ID on arch, and the
// register's note on it.
func readExpected(path, arch string) (map[string]string, map[string]*string, error) {
	out, notes := map[string]string{}, map[string]*string{}
	if path == "" {
		return out, notes, nil
	}
	rows, err := readTSV(path)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range rows {
		if len(r) < 3 {
			return nil, nil, fmt.Errorf("%w: expected results need three columns", ErrMalformed)
		}
		if r[2] != "any" && r[2] != arch {
			continue
		}
		if cat, ok := category(r[1]); ok {
			out[r[0]] = cat
			if len(r) > 3 {
				notes[r[0]] = reasonText(r[3])
			}
		}
	}
	return out, notes, nil
}

// readRuleMap reads the scaffold's rule-map.tsv and exception-groups.tsv and
// returns the excepted rules with their register entry: the section's anchor,
// title and text. All of it is in Machine's public documentation.
func readRuleMap(ruleMap, groups string) (map[string]*snapshot.Exception, error) {
	out := map[string]*snapshot.Exception{}
	if ruleMap == "" {
		return out, nil
	}
	titles, reasons := map[string]string{}, map[string]*string{}
	if groups != "" {
		rows, err := readTSV(groups)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) >= 2 && anchorRe.MatchString(r[0]) {
				titles[r[0]] = cleanTitle(r[1])
				if len(r) >= 3 {
					reasons[r[0]] = reasonText(r[2])
				}
			}
		}
	}
	rows, err := readTSV(ruleMap)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if len(r) < 3 || r[1] != "excepted" {
			continue
		}
		anchor := strings.TrimPrefix(r[2], "docs/08#")
		if !anchorRe.MatchString(anchor) {
			return nil, fmt.Errorf("%w: rule map section %q", ErrMalformed, r[2])
		}
		out[r[0]] = &snapshot.Exception{Register: "rule-map", Section: anchor, Title: titles[anchor], Reason: reasons[anchor],
			URL: snapshot.S(registerURL + "docs/08-security-model.md#" + anchor)}
	}
	return out, nil
}

// registerURL is where Machine's registers can be read.
const registerURL = "https://github.com/backbar-dev/machine/blob/main/"

// MaxReason bounds the register's reason for one exception.
const MaxReason = 2000

func reasonText(s string) *string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" || len(s) > MaxReason {
		return nil
	}
	return &s
}

func readTSV(path string) ([][]string, error) {
	data, err := bounded.ReadFile(path, MaxTSVBytes)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		rows = append(rows, strings.Split(line, "\t"))
		if len(rows) > 20000 {
			return nil, fmt.Errorf("%w: too many rows", ErrMalformed)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return rows, nil
}

func fileSHA(path string, limit int64) (string, error) {
	data, err := bounded.ReadFile(path, limit)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:]), nil
}

// RunID is a stable ID: the suite, the completion time and the start of the
// source's hash, so the same source always gives the same ID.
func RunID(suite string, completed time.Time, sourceSHA string) string {
	return fmt.Sprintf("%s-%s-%s", suite, completed.UTC().Format("2006-01-02T15-04-05Z"), sourceSHA[:6])
}

// XCCDFResults is the results file inside a scan folder.
func XCCDFResults(dir string) string { return filepath.Join(dir, "results.xml") }
