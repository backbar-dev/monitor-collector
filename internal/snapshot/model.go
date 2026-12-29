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
	KindCatalogue      = "check catalogue"
	KindDeployments    = "deployment record"
	KindManifest       = "manifest"
	KindRecords        = "evidence records"
	KindTimeline       = "operational timeline"
)

// Metric statuses. A value is present only when the status is measured.
const (
	Measured     = "measured"
	Unavailable  = "unavailable"   // the source exists but could not be read this time
	NotMeasured  = "not measured"  // nothing on this host measures it yet
	NotPublished = "not published" // measured, but the operator has not chosen to publish it
	NotSet       = "not set"       // a limit the app's configuration does not set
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

	// Published with the details, and absent without them.
	NetworkReceivedRate *Metric `json:"network_received_kib_per_second,omitempty"`
	NetworkSentRate     *Metric `json:"network_sent_kib_per_second,omitempty"`
	NetworkReceived     *Metric `json:"network_received_gib,omitempty"`
	NetworkSent         *Metric `json:"network_sent_gib,omitempty"`
	SSHBannedNow        *Metric `json:"ssh_banned_now,omitempty"`
	SSHBannedTotal      *Metric `json:"ssh_banned_total,omitempty"`
	FailedUnits         *Metric `json:"failed_units,omitempty"`

	ContainersRunning Metric `json:"containers_running"`
	// ApplicationRolesUsed is absent when the collector did not specify its counting rule.
	ApplicationRolesUsed *bool  `json:"application_roles_used,omitempty"`
	AppsRunning          Metric `json:"apps_running"`
	RequestRate          Metric `json:"request_rate"`
	LatencyP95           Metric `json:"latency_p95_ms"`
	ErrorShare           Metric `json:"error_share"`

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
	// StartedAt is when the app's primary container last started, or nil.
	StartedAt *string `json:"started_at"`
	// IdentityCheck is the mode the app's main container reports for
	// checking the sign-in service's signed identity, or nil when it does
	// not report one.
	IdentityCheck *IdentityCheck `json:"identity_check"`
	// LastSeen is when the main container stopped, when it is not running.
	LastSeen    *string     `json:"last_seen"`
	Version     Version     `json:"version"`
	Limits      Limits      `json:"limits"`
	Declaration Declaration `json:"declaration"`
	// Image, Hardening and Health describe the app's main container, and
	// Containers lists every one. They are published with the details.
	Image     *AppImage  `json:"image,omitempty"`
	Hardening *Hardening `json:"hardening,omitempty"`
	Health    *string    `json:"health,omitempty"`
	// HealthReason and IdentityReason say why the value is null, and
	// HealthAt is when Docker was asked.
	HealthReason   string         `json:"health_reason,omitempty"`
	HealthAt       *string        `json:"health_at,omitempty"`
	IdentityReason string         `json:"identity_reason,omitempty"`
	Containers     []AppContainer `json:"containers,omitempty"`
	// Purpose, Backup and Identity are the server owner's own words, from the
	// inventory. Published with the details.
	Purpose  *string  `json:"purpose,omitempty"`
	Backup   *Applies `json:"backup,omitempty"`
	Identity *Applies `json:"identity,omitempty"`
}

// Applies says whether something concerns an app. Applies is null when the
// server does not know.
type Applies struct {
	Applies *bool   `json:"applies"`
	Note    *string `json:"note"`
}

// Version statuses.
const (
	VersionPublished = "published"
	VersionWithheld  = "withheld"
	VersionUnknown   = "unknown"
)

// Version is the app's running release: the image's source revision and the
// start of its image ID, each cut to 12 characters, published only when the
// operator publishes release identifiers.
type Version struct {
	Status   string  `json:"status"`
	Revision *string `json:"revision"`
	Image    *string `json:"image"`
	Reason   string  `json:"reason,omitempty"`
}

// Limits are what the app's container configuration sets. A limit that is
// not set is a metric with the status "not set" and no value; a flag that
// could not be read is null.
type Limits struct {
	MemoryMiB              Metric `json:"memory_mib"`
	Pids                   Metric `json:"pids"`
	ReadOnlyRoot           *bool  `json:"read_only_root"`
	NoNewPrivileges        *bool  `json:"no_new_privileges"`
	AllCapabilitiesDropped *bool  `json:"all_capabilities_dropped"`
}

// Declaration statuses.
const (
	Declared    = "declared"
	NotDeclared = "not declared"
	Refused     = "refused"
	// NotRunning: the main container is stopped, so its label is not read.
	NotRunning = "not running"
)

// Declaration is the allowlisted part of the app's declaration, the label
// org.vps-app-kit.declaration its image carries. Lists that could name
// groups or paths are published as counts only, and the mail server only
// as whether one is set. Every field but Status and Reason is empty unless
// Status is declared.
type Declaration struct {
	Status       string   `json:"status"`
	Reason       string   `json:"reason,omitempty"`
	Schema       int      `json:"schema,omitempty"`
	DataClass    string   `json:"data_class,omitempty"`
	Outbound     []string `json:"outbound"`
	SMTP         *bool    `json:"smtp"`
	Roles        *int     `json:"roles"`
	MemberGroups *int     `json:"member_groups"`
	PublicPaths  *int     `json:"public_paths"`
	Webhooks     *int     `json:"webhooks"`
}

// RecordRef is one published evidence record, as records/index.json lists it.
type RecordRef struct {
	ID         string  `json:"id"`
	Schema     string  `json:"schema"`
	Topic      string  `json:"topic,omitempty"`
	Category   string  `json:"category,omitempty"`
	Path       string  `json:"path"`
	ObservedAt *string `json:"observed_at"`
	Outcome    string  `json:"outcome"`
}

// Records is records/index.json. Refused records are counted, never named.
type Records struct {
	Schema      string      `json:"schema"`
	Kind        string      `json:"kind"`
	GeneratedAt string      `json:"generated_at"`
	Status      string      `json:"status"` // collected, not configured, unavailable
	Reason      string      `json:"reason,omitempty"`
	Records     []RecordRef `json:"records"`
	Refused     int         `json:"refused"`
}

// Other aggregates every container that is not on the allowlist, without names or identifiers.
type Other struct {
	// Older collectors only supply running count and memory. Missing is not zero.
	ContainersTotal   *int    `json:"containers_total,omitempty"`
	Restarts          *Metric `json:"restarts,omitempty"`
	OOMKills          *Metric `json:"oom_kills,omitempty"`
	ContainersRunning int     `json:"containers_running"`
	MemoryMiB         Metric  `json:"memory_mib"`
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

// Exception names the register entry that accepts a result, and gives the
// reason that Machine's public register states.
type Exception struct {
	Register string  `json:"register"`
	Section  string  `json:"section"`
	Title    string  `json:"title"`
	Reason   *string `json:"reason"`
	URL      *string `json:"url"`
}

// Result is one rule or check. Underlying is set when Result is
// accepted_exception, and holds what the scanner found.
type Result struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Result     string     `json:"result"`
	Underlying string     `json:"underlying,omitempty"`
	Exception  *Exception `json:"exception"`
	// Section is the benchmark's section, and Severity its severity.
	Section  *string `json:"section"`
	Severity *string `json:"severity"`
	// Service is the Compose service that a container's check looked at. The
	// same ID then appears once for each service.
	Service string `json:"service,omitempty"`
	// URL is the page of a check that ran elsewhere.
	URL string `json:"url,omitempty"`
	// Detail is what the check found, in its own words. It is stored with
	// the run, and published only with the details.
	Detail *string `json:"detail"`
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
	// TestedOn says where the check ran, and Missing why a value is null.
	TestedOn string    `json:"tested_on,omitempty"`
	URL      string    `json:"url,omitempty"`
	Missing  []Missing `json:"missing,omitempty"`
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
	// About, Repeat and Reason are fixed text; Change compares the newest
	// run with the one before.
	About  string  `json:"about,omitempty"`
	Repeat *Repeat `json:"repeat,omitempty"`
	Reason string  `json:"reason,omitempty"`
	Change *Change `json:"change,omitempty"`
	// Catalogue is the path of the suite's texts, and NextDue when its next
	// run is due.
	Catalogue string  `json:"catalogue,omitempty"`
	NextDue   *string `json:"next_due,omitempty"`
}

// CheckCatalogue is what a suite's checks ask for and why, at
// catalogue/<suite>.json. It comes with a Machine release and never changes
// between two runs.
type CheckCatalogue struct {
	Schema   string               `json:"schema"`
	Kind     string               `json:"kind,omitempty"`
	Suite    string               `json:"suite"`
	Version  string               `json:"version"`
	Source   CatalogueSource      `json:"source"`
	Sections map[string]string    `json:"sections"`
	Checks   map[string]CheckText `json:"checks"`
	LeftOut  []LeftOut            `json:"left_out"`
}

// CatalogueSource names where the texts come from. Notice has to be shown.
type CatalogueSource struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Licence string `json:"licence"`
	Notice  string `json:"notice"`
	URL     string `json:"url"`
}

// SwitchedOff is the met_by of a check that Machine meets only with a setting
// that is off on this server.
const SwitchedOff = "switched off"

// CheckText explains one check.
type CheckText struct {
	Title     string  `json:"title"`
	Section   *string `json:"section"`
	Severity  *string `json:"severity"`
	Requires  *string `json:"requires"`
	Why       *string `json:"why"`
	Fix       *string `json:"fix"`
	MetBy     *string `json:"met_by"`
	MetByText *string `json:"met_by_text"`
	// Needs names the setting without which Machine does not do this, and
	// WhenOff says so. The collector puts what holds on this server into MetBy
	// and MetByText, and publishes neither of the two.
	Needs   string `json:"needs,omitempty"`
	WhenOff string `json:"when_off,omitempty"`
}

// LeftOut is a check that Machine takes out of the audit, with the reason.
type LeftOut struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Section  *string `json:"section"`
	Severity *string `json:"severity"`
	Reason   string  `json:"reason"`
}

// Without reports whether a check is left out.
func (c *CheckCatalogue) Without(id string) bool {
	if c == nil {
		return false
	}
	for _, l := range c.LeftOut {
		if l.ID == id {
			return true
		}
	}
	return false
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
	// OptionalFiles are listed apart so that a Monitor that does not know
	// one ignores it instead of refusing the snapshot.
	OptionalFiles []ManifestFile `json:"optional_files,omitempty"`
}

// F returns a pointer to v, for Metric values.
func F(v float64) *float64 { return &v }

// S returns a pointer to s.
func S(s string) *string { return &s }

// I returns a pointer to i.
func I(i int) *int { return &i }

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

// TimelineSource is one source of events, and whether it was read.
type TimelineSource struct {
	Name   string `json:"name"`
	Status string `json:"status"` // collected, not recorded, unavailable
	Reason string `json:"reason,omitempty"`
}

// EventEvidence names what an event rests on.
type EventEvidence struct {
	Kind string  `json:"kind"`
	Ref  *string `json:"ref"`
}

// Event is one dated operational event.
type Event struct {
	ID       string        `json:"id"`
	At       string        `json:"at"`
	FirstAt  *string       `json:"first_at"`
	Count    int           `json:"count"`
	Kind     string        `json:"kind"`
	Detail   *string       `json:"detail"`
	Outcome  string        `json:"outcome"`
	App      *string       `json:"app"`
	Release  *string       `json:"release"`
	Evidence EventEvidence `json:"evidence"`
	Reason   *string       `json:"reason"`
}

// Timeline is timeline.json.
type Timeline struct {
	Schema      string           `json:"schema"`
	Kind        string           `json:"kind"`
	GeneratedAt string           `json:"generated_at"`
	Sources     []TimelineSource `json:"sources"`
	Events      []Event          `json:"events"`
}

// TrafficRow is one app's (or other's, or the total's) requests in a window.
type TrafficRow struct {
	Name             string `json:"name"`
	Requests         Metric `json:"requests"`
	RatePerMinute    Metric `json:"rate_per_minute"`
	ErrorShare       Metric `json:"error_share"`
	ClientErrorShare Metric `json:"client_error_share"`
	P50              Metric `json:"p50_ms"`
	P95              Metric `json:"p95_ms"`
	P99              Metric `json:"p99_ms"`
}

// TrafficWindow is one view of the traffic.
type TrafficWindow struct {
	Name        string                   `json:"name"`
	From        string                   `json:"from"`
	To          string                   `json:"to"`
	StepSeconds int                      `json:"step_seconds"`
	Apps        []TrafficRow             `json:"apps"`
	Other       TrafficRow               `json:"other"`
	Total       TrafficRow               `json:"total"`
	Series      map[string][][2]*float64 `json:"series"`
}

// Traffic is traffic.json.
type Traffic struct {
	Schema             string          `json:"schema"`
	Kind               string          `json:"kind"`
	GeneratedAt        string          `json:"generated_at"`
	Status             string          `json:"status"`
	Reason             string          `json:"reason,omitempty"`
	Source             string          `json:"source"`
	Traffic            string          `json:"traffic"`
	LowVolumeThreshold int             `json:"low_volume_threshold"`
	SkippedLines       int             `json:"skipped_lines"`
	Windows            []TrafficWindow `json:"windows"`
}

// IdentityCheck is an app's signed-identity mode (GATEWAY_ASSERTION), as its
// newest healthcheck run reported it.
type IdentityCheck struct {
	Mode       string `json:"mode"`
	ReportedAt string `json:"reported_at"`
}
