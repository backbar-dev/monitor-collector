package snapshot

// The kinds of the optional files, which hold the details a server publishes
// only when its owner turns detailed publishing on.
const (
	KindSystem          = "system facts"
	KindPackages        = "package inventory"
	KindUpdates         = "update record"
	KindJobs            = "scheduled work"
	KindVulnerabilities = "vulnerability scan"
)

// Head starts every optional file.
type Head struct {
	Schema      string `json:"schema"`
	Kind        string `json:"kind"`
	GeneratedAt string `json:"generated_at"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	MeasuredAt  string `json:"measured_at,omitempty"`
	Source      string `json:"source"`
	// Missing names each fact that is null for want of a source, and why.
	Missing []Missing `json:"missing"`
}

// Missing is one fact the collector could not learn.
type Missing struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// NewHead starts an optional file that was measured.
func NewHead(kind, stamp, source string) Head {
	return Head{Schema: Schema, Kind: kind, GeneratedAt: stamp, Status: Measured, Source: source, Missing: []Missing{}}
}

// Miss records a fact that is missing.
func (h *Head) Miss(field, reason string) {
	h.Missing = append(h.Missing, Missing{Field: field, Reason: reason})
}

// OS is the operating system.
type OS struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Codename string `json:"codename"`
	// SupportEnds is the last day of Ubuntu's standard support.
	SupportEnds *string `json:"support_ends"`
}

// Kernel is the running kernel and the newest one on disk.
type Kernel struct {
	Running   *string `json:"running"`
	Installed *string `json:"installed"`
}

// SystemComponent is one part of the platform and its version.
type SystemComponent struct {
	Name    string `json:"name"`
	Title   string `json:"title"`
	Version string `json:"version"`
	Source  string `json:"source"`
}

// Machine is the Machine release the server's settings come from.
type Machine struct {
	Release        *string `json:"release"`
	AppliedCommit  *string `json:"applied_commit"`
	AppliedAt      *string `json:"applied_at"`
	CommitURL      *string `json:"commit_url"`
	DeployedCommit *string `json:"deployed_commit"`
}

// RestartNeeded says whether the server waits for a restart. Needed is null
// when that could not be read, and Packages is null when a restart is needed
// and the list of what asks for it could not be read.
type RestartNeeded struct {
	Needed   *bool    `json:"needed"`
	Packages []string `json:"packages"`
	Since    *string  `json:"since"`
}

// UpdatesPolicy is how the server installs updates by itself.
type UpdatesPolicy struct {
	Automatic        bool     `json:"automatic"`
	Sources          []string `json:"sources"`
	AutomaticRestart bool     `json:"automatic_restart"`
	RestartTime      *string  `json:"restart_time"`
	RestartTimeZone  string   `json:"restart_time_zone"`
}

// System is system.json.
type System struct {
	Head
	OS         *OS               `json:"os"`
	Kernel     Kernel            `json:"kernel"`
	Components []SystemComponent `json:"components"`
	Machine    *Machine          `json:"machine"`
	StartedAt  *string           `json:"started_at"`
	Restart    RestartNeeded     `json:"restart"`
	Policy     *UpdatesPolicy    `json:"updates_policy"`
}

// The states of a package's update.
const (
	UpdateCurrent    = "current"
	UpdateWaiting    = "waiting"
	UpdateNotChecked = "not checked"
)

// Package is one installed package.
type Package struct {
	Name         string         `json:"name"`
	Version      string         `json:"version"`
	Architecture string         `json:"architecture"`
	Origin       *string        `json:"origin"`
	UpdateState  string         `json:"update_state"`
	Update       *PackageUpdate `json:"update"`
}

// PackageUpdate is an update apt knows of and has not installed.
type PackageUpdate struct {
	Version  string `json:"version"`
	Security bool   `json:"security"`
	Phased   bool   `json:"phased"`
}

// PackageCounts are the inventory's totals. The two waiting counts are null
// when apt has not been asked.
type PackageCounts struct {
	Installed              int            `json:"installed"`
	UpdatesWaiting         *int           `json:"updates_waiting"`
	SecurityUpdatesWaiting *int           `json:"security_updates_waiting"`
	NotChecked             int            `json:"not_checked"`
	ByOrigin               map[string]int `json:"by_origin"`
}

// Packages is packages.json.
type Packages struct {
	Head
	UpdatesCheckedAt *string       `json:"updates_checked_at"`
	UpdatesStatus    string        `json:"updates_status"`
	Counts           PackageCounts `json:"counts"`
	Packages         []Package     `json:"packages"`
}

// PackageChange is one package that an update run changed.
type PackageChange struct {
	Package      string  `json:"package"`
	Architecture string  `json:"architecture"`
	Action       string  `json:"action"`
	From         *string `json:"from"`
	To           *string `json:"to"`
}

// RunRestart is whether an update run needed a restart, and got one. At is
// null for a run from before the first start on record, because the server
// may have restarted earlier than that.
type RunRestart struct {
	State *string `json:"state"` // not needed, waiting, restarted, or null
	At    *string `json:"at"`
}

// UpdateRun is one set of package changes made together.
type UpdateRun struct {
	ID         string          `json:"id"`
	StartedAt  string          `json:"started_at"`
	FinishedAt *string         `json:"finished_at"`
	By         string          `json:"by"`
	Outcome    string          `json:"outcome"`
	Counts     map[string]int  `json:"counts"`
	Restart    RunRestart      `json:"restart"`
	Changes    []PackageChange `json:"changes"`
}

// HostUpdates are the server's own updates.
type HostUpdates struct {
	Status                string      `json:"status"`
	Reason                string      `json:"reason,omitempty"`
	RecordedSince         *string     `json:"recorded_since"`
	RestartsRecordedSince *string     `json:"restarts_recorded_since"`
	Runs                  []UpdateRun `json:"runs"`
	RunsLeftOut           int         `json:"runs_left_out"`
}

// ImageVersion is one side of an app update.
type ImageVersion struct {
	Digest    *string `json:"digest"`
	Version   *string `json:"version"`
	Commit    *string `json:"commit"`
	CommitURL *string `json:"commit_url"`
}

// AppChange is one app's move from one image to another.
type AppChange struct {
	At string `json:"at"`
	// App is the name of the app's row in services.json, or null when the
	// app no longer has one. Service is the Compose service.
	App        *string       `json:"app"`
	Service    string        `json:"service"`
	Title      string        `json:"title"`
	Image      string        `json:"image"`
	From       *ImageVersion `json:"from"`
	To         ImageVersion  `json:"to"`
	CompareURL *string       `json:"compare_url"`
	Release    *string       `json:"release"`
	Outcome    string        `json:"outcome"`
	Evidence   string        `json:"evidence"`
}

// AppUpdates are the apps' updates.
type AppUpdates struct {
	Status        string      `json:"status"`
	Reason        string      `json:"reason,omitempty"`
	RecordedSince *string     `json:"recorded_since"`
	Changes       []AppChange `json:"changes"`
	// ChangesLeftOut counts the changes that could not be read or shown.
	ChangesLeftOut int `json:"changes_left_out"`
}

// Updates is updates.json.
type Updates struct {
	Head
	Host HostUpdates `json:"host"`
	Apps AppUpdates  `json:"apps"`
}

// Job is one scheduled job.
type Job struct {
	Unit         string  `json:"unit"`
	Title        string  `json:"title"`
	Platform     bool    `json:"platform"`
	LastRun      *string `json:"last_run"`
	LastFinished *string `json:"last_finished"`
	LastResult   string  `json:"last_result"`
	LastSuccess  *string `json:"last_success"`
	Reason       *string `json:"reason"`
	NextRun      *string `json:"next_run"`
}

// FailedUnit is a service systemd counts as failed.
type FailedUnit struct {
	Unit  string `json:"unit"`
	Title string `json:"title"`
}

// Scheduled is jobs.json.
type Scheduled struct {
	Head
	Jobs []Job `json:"jobs"`
	// FailedUnits is null when systemd could not be asked.
	FailedUnits []FailedUnit `json:"failed_units"`
}

// Finding is one known vulnerability in an image.
type Finding struct {
	ID        string  `json:"id"`
	Title     *string `json:"title"`
	Package   string  `json:"package"`
	Installed string  `json:"installed"`
	Fixed     *string `json:"fixed"`
	Severity  string  `json:"severity"`
	FirstSeen *string `json:"first_seen"`
	URL       *string `json:"url"`
}

// FindingCounts are one image's totals.
type FindingCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Fixable  int `json:"fixable"`
}

// ScannedImage is one running image's scan.
type ScannedImage struct {
	Image  string  `json:"image"`
	Digest *string `json:"digest"`
	// Apps are names of rows in services.json. Both lists are null when the
	// scan could not learn what runs the image.
	Apps            []string       `json:"apps"`
	Services        []string       `json:"services"`
	Scanned         bool           `json:"scanned"`
	Counts          *FindingCounts `json:"counts"`
	Findings        []Finding      `json:"findings"`
	FindingsLeftOut int            `json:"findings_left_out"`
}

// Repeat is how a reader can repeat a check.
type Repeat struct {
	Text    string `json:"text"`
	Command string `json:"command"`
	URL     string `json:"url"`
}

// Vulnerabilities is vulnerabilities.json.
type Vulnerabilities struct {
	Head
	Completed         *string        `json:"completed"`
	Tool              Tool           `json:"tool"`
	DatabaseUpdatedAt *string        `json:"database_updated_at"`
	Severities        []string       `json:"severities"`
	Images            []ScannedImage `json:"images"`
	Repeat            Repeat         `json:"repeat"`
}

// AppImage is the image an app runs, published with the details.
type AppImage struct {
	Name      string  `json:"name"`
	Tag       *string `json:"tag"`
	Digest    *string `json:"digest"`
	Version   *string `json:"version"`
	Commit    *string `json:"commit"`
	CommitURL *string `json:"commit_url"`
}

// AppContainer is one container of an app, published with the details.
type AppContainer struct {
	// Service is the Compose service, or the row's own name for a container
	// outside the server's Compose project.
	Service string `json:"service"`
	// Main marks the container that the app's own image, hardening, health,
	// limits and version describe.
	Main      bool       `json:"main"`
	Running   bool       `json:"running"`
	Image     *AppImage  `json:"image"`
	Hardening *Hardening `json:"hardening"`
	Health    *string    `json:"health"`
	// HealthReason says why Health is null, and HealthAt is when Docker was
	// asked.
	HealthReason string  `json:"health_reason,omitempty"`
	HealthAt     *string `json:"health_at,omitempty"`
}

// Hardening is how an app's container is confined, published with the
// details.
type Hardening struct {
	User                *string  `json:"user"`
	RunsAsRoot          bool     `json:"runs_as_root"`
	Privileged          bool     `json:"privileged"`
	HostNetwork         bool     `json:"host_network"`
	CapabilitiesDropped []string `json:"capabilities_dropped"`
	CapabilitiesAdded   []string `json:"capabilities_added"`
	AppArmor            string   `json:"apparmor"`
	Seccomp             string   `json:"seccomp"`
}

// ResultRef is one result that differs between two runs. Service names the
// container that a container's check looked at.
type ResultRef struct {
	ID      string `json:"id"`
	Service string `json:"service,omitempty"`
	Title   string `json:"title"`
	Was     string `json:"was,omitempty"`
	Now     string `json:"now,omitempty"`
}

// Change is what differs between a suite's newest run and the one before.
type Change struct {
	SinceRunID *string     `json:"since_run_id"`
	Since      *string     `json:"since"`
	Changed    []ResultRef `json:"changed"`
	Added      []ResultRef `json:"added"`
	Removed    []ResultRef `json:"removed"`
}

// Compare lists the results that differ between two runs. prev may be nil.
// The containers' checks have the same IDs for each service, so a result is
// known by both. texts, which may be nil, returns the suite's catalogue: a check
// that it leaves out was not removed, because it is listed there.
func Compare(prev, cur *Run, texts func() *CheckCatalogue) *Change {
	c := &Change{Changed: []ResultRef{}, Added: []ResultRef{}, Removed: []ResultRef{}}
	if prev == nil || cur == nil {
		return c
	}
	c.SinceRunID, c.Since = S(prev.RunID), prev.Completed
	type key struct{ service, id string }
	was := make(map[key]Result, len(prev.Results))
	for _, r := range prev.Results {
		was[key{r.Service, r.ID}] = r
	}
	for _, r := range cur.Results {
		k := key{r.Service, r.ID}
		p, ok := was[k]
		delete(was, k)
		switch {
		case !ok:
			c.Added = append(c.Added, ResultRef{ID: r.ID, Service: r.Service, Title: r.Title, Now: r.Result})
		case p.Result != r.Result:
			c.Changed = append(c.Changed, ResultRef{ID: r.ID, Service: r.Service, Title: r.Title, Was: p.Result, Now: r.Result})
		}
	}
	var left *CheckCatalogue
	if len(was) > 0 && texts != nil {
		left = texts()
	}
	for _, r := range prev.Results {
		if _, gone := was[key{r.Service, r.ID}]; gone && !left.Without(r.ID) {
			c.Removed = append(c.Removed, ResultRef{ID: r.ID, Service: r.Service, Title: r.Title, Was: r.Result})
		}
	}
	return c
}
