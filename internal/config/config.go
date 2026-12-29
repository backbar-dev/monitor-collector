// Package config reads the collector's settings, a JSON file owned by root.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Schema versions the configuration file.
const Schema = "backbar.monitor.collector-config/1"

const (
	RoleApplication    = "application"
	RoleInfrastructure = "infrastructure"
	RoleObservability  = "observability"
)

// App is one app on the allowlist. Services are the Compose service names
// whose containers belong to it.
type App struct {
	Name     string   `json:"name"`
	Title    string   `json:"title"`
	Services []string `json:"services"`
	// Hosts are the exact public host names that belong to the app, which
	// the proxy's log names in each request.
	Hosts []string `json:"hosts"`
	// Role is optional in legacy configs. Explicit roles classify every app
	// group for the apps-running aggregate.
	Role string `json:"role,omitempty"`
	// Purpose says in one sentence what the app is for. Backup and Identity
	// say whether backups and the signed identity check apply to it.
	Purpose  string   `json:"purpose,omitempty"`
	Backup   *Applies `json:"backup,omitempty"`
	Identity *Applies `json:"identity,omitempty"`
}

// Applies says whether something concerns an app, and in a sentence why not or
// how. Applies is null when the server's owner has not said.
type Applies struct {
	Applies *bool  `json:"applies"`
	Note    string `json:"note"`
}

// UnmarshalJSON distinguishes an omitted role from an explicit empty or null
// role while retaining the strict field checks used by Load.
func (a *App) UnmarshalJSON(data []byte) error {
	type appFields App
	fields := struct {
		*appFields
		Role json.RawMessage `json:"role"`
	}{appFields: (*appFields)(a)}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fields); err != nil {
		return err
	}
	a.Role = ""
	if fields.Role != nil {
		if err := json.Unmarshal(fields.Role, &a.Role); err != nil || a.Role == "" {
			return fmt.Errorf("config: app %s: role must be application, infrastructure or observability", a.Name)
		}
	}
	return nil
}

// Disk is one filesystem to measure, published by its label only.
type Disk struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

// Backup is one backed-up service on the allowlist.
type Backup struct {
	Service    string `json:"service"`
	LimitHours int    `json:"limit_hours"`
}

// XCCDF is one OpenSCAP results source: the weekly scan's folder on a
// server, or a `make cis-scan` report folder from a test VM.
type XCCDF struct {
	Suite       string `json:"suite"`
	Dir         string `json:"dir"`
	TargetClass string `json:"target_class"`
	// Expected is the scaffold's expected-results.tsv.
	Expected string `json:"expected"`
	// Tailoring is the tailoring file the scan used, hashed into the run.
	Tailoring string `json:"tailoring"`
	// RuleMap and ExceptionGroups are the scaffold's exception register.
	RuleMap         string `json:"rule_map"`
	ExceptionGroups string `json:"exception_groups"`
	// Arch is the architecture the expected results are read for.
	Arch string `json:"arch"`
}

// Sources names every raw input. An empty path means the source is not
// collected on this host, and its suite is listed as not yet checked.
type Sources struct {
	ProcRoot             string  `json:"proc_root"`
	CgroupRoot           string  `json:"cgroup_root"`
	DockerRoot           string  `json:"docker_root"`
	Conformance          string  `json:"conformance"`
	XCCDF                []XCCDF `json:"xccdf"`
	LiveState            string  `json:"live_state"`
	LiveStateTargetClass string  `json:"live_state_target_class"`
	// HostAudit is the folder of the weekly host audit: Lynis and Docker's
	// benchmark.
	HostAudit string `json:"host_audit,omitempty"`
	// Catalogue is the folder of the release's texts for each suite, and
	// GatewayChecks GitHub's checks of the gateway's commit. Both are read
	// only with the details.
	Catalogue     string `json:"catalogue,omitempty"`
	GatewayChecks string `json:"gateway_checks,omitempty"`
	DeployHistory string `json:"deploy_history"`
	DeployJournal string `json:"deploy_journal"`
	SiteApplied   string `json:"site_applied"`
	BackupStamps  string `json:"backup_stamps"`
	PasswdFile    string `json:"passwd_file"`
	MachineID     string `json:"machine_id"`
	// RecordsDir holds backbar.evidence/1 and backbar.cost/1 records, one
	// per file, that the operator publishes: drills, benchmarks, costs, the
	// availability checker's history and security claims.
	RecordsDir string `json:"records_dir"`
	// ExternalRecordsDir holds the one record that Machine's
	// availability-fetch role writes from the independent availability
	// checker's history. Only availability.json is read there, and only an
	// availability record whose source is external.
	ExternalRecordsDir string `json:"external_records_dir"`
	// JobResults is the scaffold's job-results folder
	// (/var/lib/vps-notify/job-results), one <unit>.json per scheduled job.
	JobResults string `json:"job_results"`
	// Interventions is the scaffold's interventions ledger
	// (/var/lib/vps-notify/interventions.jsonl).
	Interventions string `json:"interventions"`
	// CaddyAccessLog is the proxy's JSON access log.
	CaddyAccessLog string `json:"caddy_access_log"`
	// HostRoot is where the files the details are read from start: the root
	// folder, except in a test.
	HostRoot string `json:"host_root,omitempty"`
}

// Traffic holds the request aggregates' settings.
type Traffic struct {
	// LowVolumeThreshold is the fewest requests a published figure may
	// rest on; 0 means the default, 10, and the least allowed is 5.
	LowVolumeThreshold int `json:"low_volume_threshold"`
}

// Publish holds the operator's choices about evidence the public access
// matrix keeps for operators by default.
type Publish struct {
	AllContainers bool `json:"all_containers,omitempty"`
	BackupAge     bool `json:"backup_age"`
	ReleaseIDs    bool `json:"release_ids"`
	// Details publishes everything the collector can tell about how the
	// server is built, updated and hardened: its packages, updates, jobs,
	// vulnerabilities and every container. It turns AllContainers and
	// ReleaseIDs on.
	Details bool `json:"details"`
}

// Config is the whole file.
type Config struct {
	Schema         string   `json:"schema"`
	OutDir         string   `json:"out_dir"`
	StateDir       string   `json:"state_dir"`
	TargetClass    string   `json:"target_class"`
	SampleInterval int      `json:"sample_interval_seconds"`
	KeepSnapshots  int      `json:"keep_snapshots"`
	ComposeProject string   `json:"compose_project"`
	Apps           []App    `json:"apps"`
	Disks          []Disk   `json:"disks"`
	Backups        []Backup `json:"backups"`
	// GenericAccounts are the scaffold's role accounts (deploy, admin),
	// named in its public documentation, which the leak check allows.
	GenericAccounts []string `json:"generic_accounts"`
	// Settings says which of Machine's own settings are on here, for the
	// checks whose texts depend on one.
	Settings map[string]bool `json:"settings,omitempty"`
	Sources  Sources         `json:"sources"`
	Publish  Publish         `json:"publish"`
	Traffic  Traffic         `json:"traffic"`
}

var (
	nameRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	sentenceRe = regexp.MustCompile(`^[A-Z][^\x00-\x1f<>]{1,298}\.$`)
	labelRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ,()-]{0,59}$`)
	suiteRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	hostRe     = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// TargetClasses are the only target classes a run may carry.
var TargetClasses = map[string]bool{
	"live demo host":                true,
	"live host":                     true,
	"fresh test VM":                 true,
	"CI build":                      true,
	"deployed synthetic smoke test": true,
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	data, err := bounded.ReadFile(path, 256<<10)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, c.validate()
}

// LiveStateRecord is where Machine keeps the last live-state output.
const LiveStateRecord = "/var/lib/backbar-monitor/host-records/live-state.txt"

// HostAudit is where Machine's weekly host audit keeps its results.
const HostAudit = "/var/lib/vps-notify/host-audit"

// Defaults applies what one setting implies for others.
func (c *Config) Defaults() {
	if !c.Publish.Details {
		return
	}
	c.Publish.AllContainers, c.Publish.ReleaseIDs = true, true
	if c.Sources.HostRoot == "" {
		c.Sources.HostRoot = "/"
	}
	if c.Sources.LiveState == "" {
		c.Sources.LiveState = filepath.Join(c.Sources.HostRoot, LiveStateRecord)
	}
	if c.Sources.HostAudit == "" {
		c.Sources.HostAudit = filepath.Join(c.Sources.HostRoot, HostAudit)
	}
}

func (c *Config) validate() error {
	if c.Schema != Schema {
		return fmt.Errorf("config: schema must be %q", Schema)
	}
	if c.OutDir == "" || c.StateDir == "" {
		return fmt.Errorf("config: out_dir and state_dir are required")
	}
	c.Defaults()
	if c.Sources.ExternalRecordsDir != "" && c.Sources.ExternalRecordsDir == c.Sources.RecordsDir {
		return fmt.Errorf("config: external_records_dir must differ from records_dir")
	}
	if !TargetClasses[c.TargetClass] {
		return fmt.Errorf("config: target_class %q is not one of the known classes", c.TargetClass)
	}
	if c.SampleInterval < 10 || c.SampleInterval > 3600 {
		return fmt.Errorf("config: sample_interval_seconds must be 10 to 3600")
	}
	if c.KeepSnapshots == 0 {
		c.KeepSnapshots = 5
	}
	if c.KeepSnapshots < 2 || c.KeepSnapshots > 50 {
		return fmt.Errorf("config: keep_snapshots must be 2 to 50")
	}
	if len(c.Apps) > 50 || len(c.Disks) > 8 || len(c.Backups) > 50 || len(c.Sources.XCCDF) > 4 {
		return fmt.Errorf("config: too many apps, disks, backups or scan sources")
	}
	seen := map[string]bool{}
	explicitRoles := 0
	for _, a := range c.Apps {
		if !nameRe.MatchString(a.Name) || !labelRe.MatchString(a.Title) || seen[a.Name] {
			return fmt.Errorf("config: app %q needs a unique lower-case name and a plain title", a.Name)
		}
		seen[a.Name] = true
		switch a.Role {
		case "":
		case RoleApplication, RoleInfrastructure, RoleObservability:
			explicitRoles++
		default:
			return fmt.Errorf("config: app %s: role must be application, infrastructure or observability", a.Name)
		}
		for _, s := range []struct {
			text string
			on   *Applies
		}{{a.Purpose, nil}, {"", a.Backup}, {"", a.Identity}} {
			if s.on != nil {
				s.text = s.on.Note
				if s.text == "" && s.on.Applies != nil && !*s.on.Applies {
					return fmt.Errorf("config: app %s: what does not apply needs a note", a.Name)
				}
			}
			if s.text != "" && !sentenceRe.MatchString(s.text) {
				return fmt.Errorf("config: app %s: %q is not a plain sentence of at most 300 characters", a.Name, s.text)
			}
		}
		for _, s := range a.Services {
			if !nameRe.MatchString(s) {
				return fmt.Errorf("config: app %s: service %q is not a plain name", a.Name, s)
			}
		}
		if len(a.Hosts) > 10 {
			return fmt.Errorf("config: app %s: more than 10 hosts", a.Name)
		}
		for _, h := range a.Hosts {
			if !hostRe.MatchString(h) {
				return fmt.Errorf("config: app %s: host %q is not a plain host name", a.Name, h)
			}
		}
	}
	if explicitRoles != 0 {
		if explicitRoles != len(c.Apps) {
			return fmt.Errorf("config: role is required on every app when any app declares a role")
		}
		project := strings.TrimSpace(c.ComposeProject)
		if project == "" {
			return fmt.Errorf("config: compose_project is required when apps declare roles")
		}
		if project != c.ComposeProject {
			return fmt.Errorf("config: compose_project must not have surrounding whitespace when apps declare roles")
		}
		owners := map[string]string{}
		for _, a := range c.Apps {
			for _, service := range a.Services {
				if owner := owners[service]; owner != "" && owner != a.Name {
					return fmt.Errorf("config: service %q belongs to both %s and %s with explicit app roles", service, owner, a.Name)
				}
				owners[service] = a.Name
			}
		}
	}
	for _, d := range c.Disks {
		if !labelRe.MatchString(d.Label) || d.Path == "" {
			return fmt.Errorf("config: disk %q needs a plain label and a path", d.Label)
		}
	}
	for _, b := range c.Backups {
		if !nameRe.MatchString(b.Service) || b.LimitHours < 1 {
			return fmt.Errorf("config: backup %q needs a plain name and limit_hours", b.Service)
		}
	}
	for _, x := range c.Sources.XCCDF {
		if !suiteRe.MatchString(x.Suite) || !TargetClasses[x.TargetClass] || x.Dir == "" {
			return fmt.Errorf("config: xccdf source %q needs a suite, a dir and a known target_class", x.Suite)
		}
	}
	if t := c.Traffic.LowVolumeThreshold; t != 0 && t < 5 {
		return fmt.Errorf("config: traffic.low_volume_threshold must be 0 (the default, 10) or at least 5")
	}
	if c.Sources.LiveStateTargetClass == "" {
		c.Sources.LiveStateTargetClass = c.TargetClass
	}
	if !TargetClasses[c.Sources.LiveStateTargetClass] {
		return fmt.Errorf("config: live_state_target_class is not a known class")
	}
	return nil
}
