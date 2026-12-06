// Package snapshot holds the public evidence format that the collector
// writes and Monitor reads, the leak check every file passes before it is
// published, and the atomic writer.
//
// Every file carries Schema and a Kind. A file holds one kind of evidence
// only, so a reader never adds counts from different kinds together.
package snapshot

// Schema versions every evidence file. A change that a reader of version 1
// could misread takes a new version.
const Schema = "backbar.monitor.run/1"

// ManifestSchema versions manifest.json.
const ManifestSchema = "backbar.monitor.manifest/1"

// The kinds of evidence. Each file names exactly one.
const (
	KindLive           = "live measurement"
	KindAssuranceRun   = "live assurance run"
	KindAssuranceIndex = "assurance index"
	KindDeployments    = "deployment record"
	KindManifest       = "manifest"
)

// Metric statuses. A value is present only when the status is measured.
const (
	Measured     = "measured"
	Unavailable  = "unavailable"   // the source exists but could not be read this time
	NotMeasured  = "not measured"  // nothing on this host measures it yet
	NotPublished = "not published" // measured, but the operator has not chosen to publish it
)

// Result categories for one rule or check. They are never merged: an
// accepted exception keeps its underlying result alongside.
const (
	Pass              = "pass"
	Fail              = "fail"
	Error             = "error"
	NotChecked        = "not_checked"
	NotApplicable     = "not_applicable"
	AcceptedException = "accepted_exception"
)

// Run outcomes: whether the run itself completed, separately from what it found.
const (
	OutcomeCompleted = "completed"
	OutcomeFailed    = "failed to run"
	OutcomeRefused   = "input refused"
)

// Metric is one measured value with its unit, time and source. Value is nil
// unless Status is Measured, so a reader cannot mistake a gap for a zero.
type Metric struct {
	Value      *float64 `json:"value"`
	Unit       string   `json:"unit"`
	Status     string   `json:"status"`
	MeasuredAt string   `json:"measured_at,omitempty"`
	Source     string   `json:"source"`
	// WindowSeconds is the interval a rate or share was measured over.
	WindowSeconds int    `json:"window_seconds,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// Collector describes the collector itself, including what its previous
// run cost, so its own overhead is published beside what it measures.
type Collector struct {
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Cost    *CollectorCost `json:"cost"`
}

// CollectorCost is the resource use of one collector run, from getrusage.
type CollectorCost struct {
	Run        string  `json:"run"` // "previous": the run before this snapshot
	CPUMillis  float64 `json:"cpu_ms"`
	MaxRSSMiB  float64 `json:"max_rss_mib"`
	WallMillis float64 `json:"wall_ms"`
	MeasuredAt string  `json:"measured_at"`
}

// Disk is one allowlisted filesystem, by its label, never its path.
type Disk struct {
	Label           string `json:"label"`
	UsedShare       Metric `json:"used_share"`
	UsedGiB         Metric `json:"used_gib"`
	TotalGiB        Metric `json:"total_gib"`
	InodesUsedShare Metric `json:"inodes_used_share"`
}

// Backup is one allowlisted service's last successful backup.
type Backup struct {
	Service    string `json:"service"`
	AgeHours   Metric `json:"age_hours"`
	Fresh      *bool  `json:"fresh"`
	LimitHours int    `json:"limit_hours"`
}

// Summary is summary.json: the current host and request aggregates.
type Summary struct {
	Schema         string    `json:"schema"`
	Kind           string    `json:"kind"`
	GeneratedAt    string    `json:"generated_at"`
	TargetClass    string    `json:"target_class"`
	SampleInterval int       `json:"sample_interval_seconds"`
	Collector      Collector `json:"collector"`

	MemoryTotalMiB     Metric `json:"memory_total_mib"`
	MemoryAvailableMiB Metric `json:"memory_available_mib"`
	SwapTotalMiB       Metric `json:"swap_total_mib"`
	SwapUsedMiB        Metric `json:"swap_used_mib"`
	CPUCores           Metric `json:"cpu_cores"`
	CPUBusyShare       Metric `json:"cpu_busy_share"`
	Load1              Metric `json:"load_1m"`
	Load5              Metric `json:"load_5m"`
	Load15             Metric `json:"load_15m"`
	Load1PerCore       Metric `json:"load_1m_per_core"`
	ContainersRunning  Metric `json:"containers_running"`
	AppsRunning        Metric `json:"apps_running"`
	RequestRate        Metric `json:"request_rate"`
	LatencyP95         Metric `json:"latency_p95_ms"`
	ErrorShare         Metric `json:"error_share"`

	Disks            []Disk   `json:"disks"`
	BackupsStatus    string   `json:"backups_status"`
	Backups          []Backup `json:"backups"`
	MemoryAccounting string   `json:"memory_accounting"`
	CPUAccounting    string   `json:"cpu_accounting"`
}

// Series is one downsampled series. Each point is [unix seconds, value],
// with a null value where no sample was taken.
type Series struct {
	Unit   string        `json:"unit"`
	Points [][2]*float64 `json:"points"`
}

// Window is one view of the history at one step.
type Window struct {
	Name        string            `json:"name"`
	StepSeconds int               `json:"step_seconds"`
	Aggregation string            `json:"aggregation"`
	Series      map[string]Series `json:"series"`
}

// History is history.json.
type History struct {
	Schema      string   `json:"schema"`
	Kind        string   `json:"kind"`
	GeneratedAt string   `json:"generated_at"`
	TimeUnit    string   `json:"time_unit"`
	Source      string   `json:"source"`
	Windows     []Window `json:"windows"`
}

// App is one allowlisted app in services.json.
type App struct {
	Name              string `json:"name"`
	Title             string `json:"title"`
	Status            string `json:"status"` // running, not running, not found
	ContainersRunning int    `json:"containers_running"`
	ContainersTotal   int    `json:"containers_total"`
	MemoryMiB         Metric `json:"memory_mib"`
	Restarts          Metric `json:"restarts"`
	OOMKills          Metric `json:"oom_kills"`
}

// Other aggregates every container that is not on the allowlist, by count
// and total memory only.
type Other struct {
	ContainersRunning int    `json:"containers_running"`
	MemoryMiB         Metric `json:"memory_mib"`
}

// Services is services.json.
type Services struct {
	Schema           string `json:"schema"`
	Kind             string `json:"kind"`
	GeneratedAt      string `json:"generated_at"`
	MeasuredAt       string `json:"measured_at"`
	Status           string `json:"status"`
	Source           string `json:"source"`
	MemoryAccounting string `json:"memory_accounting"`
	Apps             []App  `json:"apps"`
	Other            Other  `json:"other"`
}

// Deployment is one switch of the live release, with the outcome the deploy
// journal recorded for it.
type Deployment struct {
	At            string  `json:"at"`
	Outcome       string  `json:"outcome"`
	SitesAnswered *int    `json:"sites_answered"`
	Release       *string `json:"release"`
	Interruption  Metric  `json:"interruption_seconds"`
}

// Deployments is deployments.json.
type Deployments struct {
	Schema      string       `json:"schema"`
	Kind        string       `json:"kind"`
	GeneratedAt string       `json:"generated_at"`
	Status      string       `json:"status"`
	Source      string       `json:"source"`
	ReleaseIDs  string       `json:"release_ids"` // published or withheld
	Deployments []Deployment `json:"deployments"`
}

// Counts holds the six categories, never merged.
type Counts struct {
	Pass              int `json:"pass"`
	Fail              int `json:"fail"`
	Error             int `json:"error"`
	NotChecked        int `json:"not_checked"`
	NotApplicable     int `json:"not_applicable"`
	AcceptedException int `json:"accepted_exception"`
}

// Add counts one result in its category.
func (c *Counts) Add(category string) {
	switch category {
	case Pass:
		c.Pass++
	case Fail:
		c.Fail++
	case Error:
		c.Error++
	case NotChecked:
		c.NotChecked++
	case NotApplicable:
		c.NotApplicable++
	case AcceptedException:
		c.AcceptedException++
	}
}

// Exception names the register entry that accepts a result. The register's
// prose stays in the scaffold's documentation.
type Exception struct {
	Register string `json:"register"`
	Section  string `json:"section"`
	Title    string `json:"title"`
}

// Result is one rule or check. Underlying is set when Result is
// accepted_exception, and holds what the scanner found.
type Result struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Result     string     `json:"result"`
	Underlying string     `json:"underlying,omitempty"`
	Exception  *Exception `json:"exception"`
}

// Tool names the scanner or check that produced a run.
type Tool struct {
	Name    string  `json:"name"`
	Version *string `json:"version"`
}

// Benchmark names the benchmark content and tailoring a run used.
type Benchmark struct {
	Name            string  `json:"name"`
	Content         *string `json:"content"`
	TailoringSHA256 *string `json:"tailoring_sha256"`
}

// Component names the deployed component a run is bound to.
type Component struct {
	Name        string  `json:"name"`
	Commit      *string `json:"commit"`
	ImageDigest *string `json:"image_digest"`
}

// Score is published only as a numerator and denominator, with what was
// left out and why.
type Score struct {
	Numerator   int    `json:"numerator"`
	Denominator int    `json:"denominator"`
	Excluded    string `json:"excluded"`
}

// Run is one assurance run, at assurance/<suite>/<run_id>.json.
type Run struct {
	Schema         string     `json:"schema"`
	Kind           string     `json:"kind"`
	RunID          string     `json:"run_id"`
	Suite          string     `json:"suite"`
	Tool           Tool       `json:"tool"`
	Benchmark      *Benchmark `json:"benchmark"`
	TargetClass    string     `json:"target_class"`
	Component      Component  `json:"component"`
	ConfigRevision *string    `json:"config_revision"`
	Started        *string    `json:"started"`
	Completed      *string    `json:"completed"`
	Collected      string     `json:"collected"`
	Outcome        string     `json:"outcome"`
	Counts         Counts     `json:"counts"`
	Score          *Score     `json:"score"`
	Results        []Result   `json:"results"`
	DeployedMatch  *bool      `json:"deployed_match"`
	SourceSHA256   string     `json:"source_sha256"`
	Withheld       string     `json:"withheld"`
}

// RunRef is a run as listed in the index.
type RunRef struct {
	RunID      string  `json:"run_id"`
	Completed  *string `json:"completed"`
	Outcome    string  `json:"outcome"`
	Counts     Counts  `json:"counts"`
	Superseded bool    `json:"superseded"`
	Path       string  `json:"path"`
}

// Attempt is the last time the collector tried to read a suite's source.
type Attempt struct {
	At      string `json:"at"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason,omitempty"`
}

// SuiteEntry is one suite in the index. Status is "collected" when at
// least one run exists, or "not yet checked" when none does.
type SuiteEntry struct {
	Suite         string   `json:"suite"`
	Title         string   `json:"title"`
	EvidenceKind  string   `json:"evidence_kind"`
	TargetClass   string   `json:"target_class"`
	Status        string   `json:"status"`
	ExpectedEvery int      `json:"expected_every_seconds"`
	LastAttempt   *Attempt `json:"last_attempt"`
	LastSuccess   *RunRef  `json:"last_success"`
	Runs          []RunRef `json:"runs"`
}

// Index is assurance/index.json.
type Index struct {
	Schema      string       `json:"schema"`
	Kind        string       `json:"kind"`
	GeneratedAt string       `json:"generated_at"`
	Suites      []SuiteEntry `json:"suites"`
}

// ManifestFile is one file in the manifest.
type ManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Manifest is manifest.json.
type Manifest struct {
	Schema      string         `json:"schema"`
	Kind        string         `json:"kind"`
	RunSchema   string         `json:"run_schema"`
	GeneratedAt string         `json:"generated_at"`
	Collector   string         `json:"collector"`
	Files       []ManifestFile `json:"files"`
}

// F returns a pointer to v, for Metric values.
func F(v float64) *float64 { return &v }

// S returns a pointer to s.
func S(s string) *string { return &s }

// B returns a pointer to b.
func B(b bool) *bool { return &b }

// Measure builds a measured metric.
func Measure(v float64, unit, source, at string) Metric {
	return Metric{Value: F(v), Unit: unit, Status: Measured, Source: source, MeasuredAt: at}
}

// Gap builds a metric with no value and a reason.
func Gap(status, unit, source, reason string) Metric {
	return Metric{Unit: unit, Status: status, Source: source, Reason: reason}
}
