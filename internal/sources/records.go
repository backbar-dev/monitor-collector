package sources

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Bounds on the records folder. The snapshot holds at most 400 files, and
// the assurance archive may use up to 156 of them.
const (
	MaxRecords     = 200
	MaxRecordBytes = 64 << 10
	MaxRecordFiles = 1000 // entries looked at in the folder, before refusing the rest
	// MaxRecordsBytes is the most the records may take of a snapshot, so the
	// always-needed files still fit within its 16 MiB.
	MaxRecordsBytes = 6 << 20
)

// The record formats, as the examples repository defines them
// (evidence/record-1.schema.json and evidence/cost-1.schema.json).
const (
	EvidenceSchema = "backbar.evidence/1"
	CostSchema     = "backbar.cost/1"
)

var (
	recordIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,119}$`)
	commitRe    = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	digestRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hexRe       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	periodRe    = regexp.MustCompile(`^20\d\d-(0[1-9]|1[0-2])$`)
	currencyRe  = regexp.MustCompile(`^[A-Z]{3}$`)
	measureRe   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	urlPrefixes = []string{"https://", "evidence/", "sessions/", "rejected-builds/"}
)

// basisSources gives the source kinds each basis may have on a recorded
// cost line, matching the examples repository's validate.py.
var basisSources = map[string][]string{
	"invoice":    {"invoice"},
	"billing":    {"provider-billing", "ledger"},
	"list-price": {"price-list"},
	"usage":      {"usage", "provider-billing"},
	"amortised":  {"invoice", "registrar", "provider-billing"},
	"no cost":    {"licence", "none"},
}

func oneOf(v string, set ...string) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

// Source names a record's origin.
type Source struct {
	Kind    string  `json:"kind"`
	Name    string  `json:"name"`
	Version *string `json:"version,omitempty"`
}

// Scope is what a record covers.
type Scope struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
	Traffic     string `json:"traffic,omitempty"`
}

// Release is what a record was observed against; a null is unknown.
type Release struct {
	Component   string  `json:"component"`
	Version     *string `json:"version"`
	Commit      *string `json:"commit"`
	ImageDigest *string `json:"image_digest,omitempty"`
}

// RecordCounts are the six categories.
type RecordCounts struct {
	Pass              *int `json:"pass"`
	Fail              *int `json:"fail"`
	Error             *int `json:"error"`
	NotChecked        *int `json:"not_checked"`
	NotApplicable     *int `json:"not_applicable"`
	AcceptedException *int `json:"accepted_exception"`
}

// Freshness is a limit, or historical.
type Freshness struct {
	LimitSeconds *int  `json:"limit_seconds,omitempty"`
	Historical   *bool `json:"historical,omitempty"`
}

// Link is one piece of evidence.
type Link struct {
	Label    string `json:"label"`
	URL      string `json:"url,omitempty"`
	Withheld string `json:"withheld,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

// Measure is one named figure, or a stated gap.
type Measure struct {
	Name   string   `json:"name"`
	Label  string   `json:"label"`
	Unit   *string  `json:"unit"`
	Value  *float64 `json:"value"`
	Status string   `json:"status"`
	Reason string   `json:"reason,omitempty"`
}

// Reconstructed names what a back-filled record was rebuilt from.
type Reconstructed struct {
	From []string `json:"from"`
}

// Correction is one change to a recorded value.
type Correction struct {
	At      string          `json:"at"`
	Field   string          `json:"field"`
	Was     json.RawMessage `json:"was"`
	Now     json.RawMessage `json:"now"`
	Because string          `json:"because"`
}

// Record holds a backbar.evidence/1 or a backbar.cost/1 record. Fields of
// the other format stay empty and are left out when it is written again.
type Record struct {
	Schema string `json:"schema"`
	ID     string `json:"id"`
	// backbar.evidence/1
	Subject       string         `json:"subject"`
	Source        *Source        `json:"source"`
	ObservedAt    *string        `json:"observed_at"`
	Scope         *Scope         `json:"scope,omitempty"`
	Release       *Release       `json:"release,omitempty"`
	Outcome       string         `json:"outcome,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	Expected      string         `json:"expected,omitempty"`
	Method        string         `json:"method"`
	Counts        *RecordCounts  `json:"counts,omitempty"`
	Freshness     *Freshness     `json:"freshness"`
	Evidence      []Link         `json:"evidence"`
	Excerpt       string         `json:"excerpt,omitempty"`
	Reconstructed *Reconstructed `json:"reconstructed,omitempty"`
	Supersedes    string         `json:"supersedes,omitempty"`
	Corrections   []Correction   `json:"corrections,omitempty"`
	Topic         string         `json:"topic,omitempty"`
	Category      string         `json:"category,omitempty"`
	Measures      []Measure      `json:"measures,omitempty"`
	// backbar.cost/1
	Period   string   `json:"period,omitempty"`
	Line     string   `json:"line,omitempty"`
	Ledger   string   `json:"ledger,omitempty"`
	Status   string   `json:"status,omitempty"`
	Amount   *float64 `json:"amount,omitempty"`
	Currency *string  `json:"currency,omitempty"`
	Basis    string   `json:"basis,omitempty"`
}

// ReadRecords reads every record in dir. It returns the records that pass
// their format's rules, sorted by ID, and how many files it refused. The
// caller still runs each through the leak check.
func ReadRecords(dir string, now time.Time) ([]Record, int, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, 0, err
	}
	if !info.IsDir() {
		return nil, 0, errors.New("records: not a folder")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	refused := 0
	byID := map[string][]Record{}
	looked := 0
	for _, e := range entries {
		looked++
		if looked > MaxRecordFiles {
			refused += len(entries) - MaxRecordFiles
			break
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".json") {
			refused++
			continue
		}
		// A hard link could make a file elsewhere on the host a record.
		if info, err := e.Info(); err != nil || linkCount(info) != 1 {
			refused++
			continue
		}
		data, err := bounded.ReadFileNoFollow(filepath.Join(dir, name), MaxRecordBytes)
		if err != nil {
			refused++
			continue
		}
		r, err := parseRecord(data, now)
		if err != nil || strings.HasPrefix(r.ID, ExternalIDPrefix) {
			refused++
			continue
		}
		byID[r.ID] = append(byID[r.ID], r)
	}
	var out []Record
	for _, rs := range byID {
		if len(rs) > 1 {
			refused += len(rs) // an ID names one observation only
			continue
		}
		out = append(out, rs[0])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > MaxRecords {
		refused += len(out) - MaxRecords
		out = out[:MaxRecords]
	}
	return out, refused, nil
}

func parseRecord(data []byte, now time.Time) (Record, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Record
	if err := dec.Decode(&r); err != nil || dec.More() {
		return r, fmt.Errorf("%w: record", ErrMalformed)
	}
	// Go matches JSON keys without regard to case; the formats do not.
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) != nil {
		return r, ErrMalformed
	}
	for k := range keys {
		if k != strings.ToLower(k) {
			return r, ErrMalformed
		}
	}
	if !recordIDRe.MatchString(r.ID) || r.ID == "index" {
		return r, ErrMalformed
	}
	var problem string
	switch r.Schema {
	case EvidenceSchema:
		problem = checkEvidence(&r, keys, now)
	case CostSchema:
		problem = checkCost(&r, keys, now)
	default:
		problem = "schema"
	}
	if problem != "" {
		return r, fmt.Errorf("%w: %s", ErrMalformed, problem)
	}
	return r, nil
}

func checkTime(s *string, now time.Time) string {
	if s == nil {
		return ""
	}
	if !strings.HasSuffix(*s, "Z") {
		return "time not in UTC"
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return "time"
	}
	if t.After(now.Add(5 * time.Minute)) {
		return "time in the future"
	}
	return ""
}

func checkLinks(ls []Link) string {
	if len(ls) == 0 || len(ls) > 20 {
		return "evidence"
	}
	for _, l := range ls {
		if l.Label == "" || (l.URL == "") == (l.Withheld == "") {
			return "evidence link"
		}
		if l.URL != "" {
			ok := false
			for _, p := range urlPrefixes {
				ok = ok || strings.HasPrefix(l.URL, p)
			}
			if !ok || strings.ContainsAny(l.URL, " \t\r\n\"'<>`\\") || strings.Contains(l.URL, "..") {
				return "evidence url"
			}
		}
		if l.Withheld != "" && len(l.Withheld) < 3 {
			return "evidence withheld"
		}
		if l.SHA256 != "" && !hexRe.MatchString(l.SHA256) {
			return "evidence sha256"
		}
	}
	return ""
}

func checkFreshness(f *Freshness) string {
	if f == nil {
		return "freshness"
	}
	limit := f.LimitSeconds != nil && f.Historical == nil && *f.LimitSeconds >= 60
	hist := f.Historical != nil && *f.Historical && f.LimitSeconds == nil
	if !limit && !hist {
		return "freshness"
	}
	return ""
}

func checkEvidence(r *Record, keys map[string]json.RawMessage, now time.Time) string {
	for _, k := range []string{"period", "line", "ledger", "status", "amount", "currency", "basis"} {
		if _, ok := keys[k]; ok {
			return "cost field in an evidence record"
		}
	}
	for _, k := range []string{"subject", "source", "observed_at", "scope", "release", "outcome", "method", "freshness", "evidence"} {
		if _, ok := keys[k]; !ok {
			return "missing " + k
		}
	}
	if len(r.Subject) < 3 || len(r.Subject) > 300 || len(r.Method) < 3 || len(r.Excerpt) > 2000 {
		return "text"
	}
	if r.Source == nil || r.Source.Name == "" || !oneOf(r.Source.Kind, "ci", "host", "drill", "local-run", "build-journal", "review", "external") {
		return "source"
	}
	if r.Scope == nil || r.Scope.Name == "" || !oneOf(r.Scope.Kind, "app", "site", "host", "server", "gateway", "platform", "build") ||
		!oneOf(r.Scope.Environment, "production", "demo", "drill", "ci", "local") ||
		(r.Scope.Traffic != "" && !oneOf(r.Scope.Traffic, "organic", "synthetic", "none")) {
		return "scope"
	}
	if r.Release == nil || r.Release.Component == "" {
		return "release"
	}
	var rel map[string]json.RawMessage
	if json.Unmarshal(keys["release"], &rel) != nil {
		return "release"
	}
	if _, ok := rel["version"]; !ok {
		return "release version"
	}
	if _, ok := rel["commit"]; !ok {
		return "release commit"
	}
	if r.Release.Commit != nil && !commitRe.MatchString(*r.Release.Commit) {
		return "release commit"
	}
	if r.Release.ImageDigest != nil && !digestRe.MatchString(*r.Release.ImageDigest) {
		return "release digest"
	}
	if !oneOf(r.Outcome, "pass", "fail", "unknown", "not_checked") {
		return "outcome"
	}
	result := r.Outcome == "pass" || r.Outcome == "fail"
	if !result && len(r.Reason) < 10 {
		return "a missing result needs a reason"
	}
	if !result && r.Counts != nil {
		return "a missing result has no counts"
	}
	if r.Expected != "" && !oneOf(r.Expected, "pass", "fail") {
		return "expected"
	}
	if r.ObservedAt == nil && r.Outcome != "not_checked" {
		return "observed_at"
	}
	if p := checkTime(r.ObservedAt, now); p != "" {
		return p
	}
	if r.Counts != nil {
		c := r.Counts
		all := []*int{c.Pass, c.Fail, c.Error, c.NotChecked, c.NotApplicable, c.AcceptedException}
		for _, v := range all {
			if v == nil || *v < 0 {
				return "counts"
			}
		}
		bad := *c.Fail + *c.Error
		if r.Outcome == "pass" && bad > 0 || r.Outcome == "fail" && bad == 0 {
			return "counts disagree with the outcome"
		}
	}
	if p := checkFreshness(r.Freshness); p != "" {
		return p
	}
	if p := checkLinks(r.Evidence); p != "" {
		return p
	}
	if r.Topic != "" && !oneOf(r.Topic, "security", "drill", "benchmark", "availability", "rejected-build", "build", "other") {
		return "topic"
	}
	cats := []string{"host-hardening", "container-isolation", "authentication", "app-authorisation", "supply-chain", "cryptographic-readiness", "secrets", "recovery"}
	if r.Category != "" && !oneOf(r.Category, cats...) {
		return "category"
	}
	if r.Topic == "security" && r.Category == "" {
		return "a security claim needs a category"
	}
	if r.Topic == "drill" && r.Category != "" && r.Category != "recovery" {
		return "a drill is a recovery claim"
	}
	if len(r.Measures) > 20 {
		return "measures"
	}
	seen := map[string]bool{}
	for _, m := range r.Measures {
		if !measureRe.MatchString(m.Name) || seen[m.Name] || len(m.Label) < 2 || m.Unit == nil {
			return "measure"
		}
		seen[m.Name] = true
		switch m.Status {
		case "measured":
			if m.Value == nil {
				return "a measured figure needs a number"
			}
		case "not measured":
			if m.Value != nil || len(m.Reason) < 10 {
				return "a gap has no value and has a reason"
			}
		default:
			return "measure status"
		}
	}
	for _, c := range r.Corrections {
		if c.At == "" || c.Field == "" || len(c.Because) < 10 {
			return "correction"
		}
	}
	if r.Reconstructed != nil && len(r.Reconstructed.From) == 0 {
		return "reconstructed"
	}
	return ""
}

func checkCost(r *Record, keys map[string]json.RawMessage, now time.Time) string {
	for _, k := range []string{"scope", "release", "outcome", "expected", "counts", "excerpt", "reconstructed", "topic", "category", "measures"} {
		if _, ok := keys[k]; ok {
			return "evidence field in a cost record"
		}
	}
	for _, k := range []string{"period", "line", "ledger", "subject", "status", "amount", "currency", "basis", "observed_at", "source", "method", "evidence", "freshness"} {
		if _, ok := keys[k]; !ok {
			return "missing " + k
		}
	}
	if !periodRe.MatchString(r.Period) || len(r.Subject) < 3 || len(r.Subject) > 300 || len(r.Method) < 3 {
		return "period or text"
	}
	if !oneOf(r.Line, "vps", "backup-storage", "email", "domain", "monitoring", "drill-infrastructure", "ci", "backbar") ||
		!oneOf(r.Ledger, "ordinary", "demonstration") ||
		!oneOf(r.Basis, "invoice", "billing", "list-price", "usage", "amortised", "no cost", "not recorded") {
		return "line, ledger or basis"
	}
	if r.Source == nil || r.Source.Name == "" || r.Source.Version != nil ||
		!oneOf(r.Source.Kind, "invoice", "provider-billing", "price-list", "usage", "registrar", "licence", "ledger", "none") {
		return "source"
	}
	switch r.Status {
	case "not recorded":
		if r.Amount != nil || r.Currency != nil || r.Basis != "not recorded" || len(r.Reason) < 10 {
			return "a line not recorded has no amount and has a reason"
		}
	case "recorded":
		if r.Amount == nil || *r.Amount < 0 || r.Currency == nil || !currencyRe.MatchString(*r.Currency) ||
			r.Basis == "not recorded" || r.ObservedAt == nil {
			return "a recorded line needs an amount, a currency, a basis and a time"
		}
		// No cost: Backbar under its licence, or monitoring on hardware
		// already owned (source none), and nothing else.
		if r.Basis == "no cost" && (*r.Amount != 0 ||
			!((r.Line == "backbar" && r.Source.Kind == "licence") || (r.Line == "monitoring" && r.Source.Kind == "none"))) {
			return "no cost is only for Backbar or monitoring on hardware already owned"
		}
		// A recorded basis fixes its source kind, so no figure can claim
		// to be an invoice, a bill or a price unless its source is one.
		if !oneOf(r.Source.Kind, basisSources[r.Basis]...) {
			return "the basis and the source kind disagree"
		}
		if r.Basis == "list-price" {
			cited := false
			for _, l := range r.Evidence {
				cited = cited || strings.HasPrefix(l.URL, "https://")
			}
			if !cited {
				return "a list price cites the page it was read from"
			}
		}
	default:
		return "status"
	}
	if p := checkTime(r.ObservedAt, now); p != "" {
		return p
	}
	if p := checkFreshness(r.Freshness); p != "" {
		return p
	}
	return checkLinks(r.Evidence)
}

// costOut is how a cost record is written again: every field present, so
// a line not recorded keeps its null amount and currency.
type costOut struct {
	Schema      string       `json:"schema"`
	ID          string       `json:"id"`
	Period      string       `json:"period"`
	Line        string       `json:"line"`
	Ledger      string       `json:"ledger"`
	Subject     string       `json:"subject"`
	Status      string       `json:"status"`
	Amount      *float64     `json:"amount"`
	Currency    *string      `json:"currency"`
	Basis       string       `json:"basis"`
	Reason      string       `json:"reason,omitempty"`
	ObservedAt  *string      `json:"observed_at"`
	Source      *Source      `json:"source"`
	Method      string       `json:"method"`
	Evidence    []Link       `json:"evidence"`
	Freshness   *Freshness   `json:"freshness"`
	Supersedes  string       `json:"supersedes,omitempty"`
	Corrections []Correction `json:"corrections,omitempty"`
}

// evidenceOut is how an evidence record is written again.
type evidenceOut struct {
	Schema        string         `json:"schema"`
	ID            string         `json:"id"`
	Subject       string         `json:"subject"`
	Source        *Source        `json:"source"`
	ObservedAt    *string        `json:"observed_at"`
	Scope         *Scope         `json:"scope"`
	Release       *Release       `json:"release"`
	Outcome       string         `json:"outcome"`
	Reason        string         `json:"reason,omitempty"`
	Expected      string         `json:"expected,omitempty"`
	Method        string         `json:"method"`
	Counts        *RecordCounts  `json:"counts,omitempty"`
	Freshness     *Freshness     `json:"freshness"`
	Evidence      []Link         `json:"evidence"`
	Excerpt       string         `json:"excerpt,omitempty"`
	Reconstructed *Reconstructed `json:"reconstructed,omitempty"`
	Supersedes    string         `json:"supersedes,omitempty"`
	Corrections   []Correction   `json:"corrections,omitempty"`
	Topic         string         `json:"topic,omitempty"`
	Category      string         `json:"category,omitempty"`
	Measures      []Measure      `json:"measures,omitempty"`
}

// MarshalJSON writes the record in its own format's shape only.
func (r Record) MarshalJSON() ([]byte, error) {
	if r.Schema == CostSchema {
		return json.Marshal(costOut{r.Schema, r.ID, r.Period, r.Line, r.Ledger, r.Subject, r.Status, r.Amount,
			r.Currency, r.Basis, r.Reason, r.ObservedAt, r.Source, r.Method, r.Evidence, r.Freshness,
			r.Supersedes, r.Corrections})
	}
	return json.Marshal(evidenceOut{r.Schema, r.ID, r.Subject, r.Source, r.ObservedAt, r.Scope, r.Release,
		r.Outcome, r.Reason, r.Expected, r.Method, r.Counts, r.Freshness, r.Evidence, r.Excerpt,
		r.Reconstructed, r.Supersedes, r.Corrections, r.Topic, r.Category, r.Measures})
}

// ExternalRecordName is the one file read from the external records folder.
const ExternalRecordName = "availability.json"

// ExternalIDPrefix starts every external record's ID, and no operator
// record's.
const ExternalIDPrefix = "external."

// ReadExternalRecords reads the external records folder, which holds only
// the availability record that a separate, network-reaching job writes. It
// reads availability.json alone, and accepts it only as an evidence record
// with the topic availability and a source of kind external, so that folder
// can never carry a security claim, a cost or anything else. Every other
// entry is counted as refused.
func ReadExternalRecords(dir string, now time.Time) ([]Record, int, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, 0, err
	}
	if !info.IsDir() {
		return nil, 0, errors.New("external records: not a folder")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	refused := 0
	var out []Record
	for i, e := range entries {
		if i >= MaxRecordFiles {
			refused += len(entries) - MaxRecordFiles
			break
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if name != ExternalRecordName || !e.Type().IsRegular() {
			refused++
			continue
		}
		if info, err := e.Info(); err != nil || linkCount(info) != 1 {
			refused++
			continue
		}
		data, err := bounded.ReadFileNoFollow(filepath.Join(dir, name), MaxRecordBytes)
		if err != nil {
			refused++
			continue
		}
		r, err := parseRecord(data, now)
		// The external record can only describe availability: it carries the
		// external. prefix no operator record may use, no category, and it
		// supersedes nothing, so it can never displace, hide or reclassify an
		// operator record.
		if err != nil || r.Schema != EvidenceSchema || r.Topic != "availability" ||
			r.Source == nil || r.Source.Kind != "external" || !strings.HasPrefix(r.ID, ExternalIDPrefix) ||
			r.Category != "" || r.Supersedes != "" {
			refused++
			continue
		}
		out = append(out, r)
	}
	return out, refused, nil
}

// MergeRecords joins the operator's records and the external ones. An
// external record whose ID an operator record already has is refused; the
// operator's record stays.
func MergeRecords(a, b []Record) ([]Record, int) {
	have := map[string]bool{}
	for _, r := range a {
		have[r.ID] = true
	}
	refused := 0
	out := append([]Record{}, a...)
	for _, r := range b {
		if have[r.ID] {
			refused++
			continue
		}
		have[r.ID] = true
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > MaxRecords {
		refused += len(out) - MaxRecords
		out = out[:MaxRecords]
	}
	return out, refused
}
