// Package collect runs one collection: it measures the host, reads the
// evidence sources, and publishes one snapshot.
package collect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/details"
	"github.com/backbar-dev/monitor-collector/internal/history"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
	"github.com/backbar-dev/monitor-collector/internal/timeline"
	"github.com/backbar-dev/monitor-collector/internal/traffic"
)

// Version is the collector's version, published in every snapshot.
var Version = "0.1.0"

// Name is the collector's name in the snapshot.
const Name = "monitor-collector"

// Suite is one entry in the catalogue of assurance suites. Every suite is
// always listed, so a suite with no runs reads "not yet checked" instead of
// disappearing.
type Suite struct {
	ID    string
	Title string
	Every time.Duration
	// About says what the check is, Repeat how a reader can repeat it, and
	// Reason why a server has no result where Machine does not keep one.
	About  string
	Repeat *snapshot.Repeat
	Reason string
}

const machineBlob = "https://github.com/backbar-dev/machine/blob/main/"

// Catalogue is the fixed list of suites, in the order pages show them.
var Catalogue = []Suite{
	{"cis-host", "Ubuntu CIS host", 8 * 24 * time.Hour,
		"OpenSCAP compares the server with the Centre for Internet Security's Level 2 benchmark for Ubuntu 24.04, one rule at a time.",
		&snapshot.Repeat{Text: "Anyone can run the same scan on an Ubuntu 24.04 server. OpenSCAP and the ComplianceAsCode rules are free, and Machine publishes the tailoring file that names the accepted exceptions.",
			Command: "oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis_level2_server_cloud_vps --tailoring-file ssg-ubuntu2404-tailoring.xml --results results.xml ssg-ubuntu2404-ds.xml",
			URL:     machineBlob + "docs/06-auditing.md"},
		"The weekly scan is not switched on for this server, or it has not run yet."},
	{"live-state", "Live-state checks", 8 * 24 * time.Hour,
		"These checks read what is in force on the running server, not only what its files say.",
		&snapshot.Repeat{Text: "Machine publishes the script. An administrator can run it on any server that Machine set up.",
			Command: "sudo bash scripts/cis/live-state.sh", URL: machineBlob + "scripts/cis/live-state.sh"},
		"The server has not recorded the result of these checks yet."},
	{"conformance", "Machine conformance", 8 * 24 * time.Hour,
		"This check confirms that every scheduled job Machine expects is installed, switched on and on time, and that the server's settings match its Machine release.",
		&snapshot.Repeat{Text: "An administrator can run the check on any server that Machine set up.",
			Command: "sudo vps-conformance", URL: machineBlob + "scripts/host/vps-conformance.py"},
		"The weekly check has not run yet."},
	{"lynis", "Lynis audit", 8 * 24 * time.Hour,
		"Lynis is a general security audit for Linux servers.",
		&snapshot.Repeat{Text: "Anyone can run Lynis on a Linux server.", Command: "sudo lynis audit system", URL: "https://cisofy.com/lynis/"},
		"The weekly host audit is not switched on for this server, or it has not run yet."},
	{"docker-host", "Docker host benchmark", 8 * 24 * time.Hour,
		"This audit compares Docker's own settings with the Centre for Internet Security's Docker benchmark.",
		&snapshot.Repeat{Text: "Anyone can run Docker Bench for Security on a Docker server.", Command: "sudo sh docker-bench-security.sh",
			URL: "https://github.com/docker/docker-bench-security"},
		"The weekly host audit is not switched on for this server, or it has not run yet."},
	{"container-policy", "Container policy", 8 * 24 * time.Hour,
		"This audit checks that every container runs without needless privileges.",
		&snapshot.Repeat{Text: "Machine publishes the script. An administrator can run it on any server that Machine set up.",
			Command: "ansible-playbook scaffold/ansible/audit-compose.yml", URL: machineBlob + "docs/06-auditing.md"},
		"The weekly host audit is not switched on for this server, or it has not run yet."},
	{"ssh", "SSH audit", 8 * 24 * time.Hour,
		"ssh-audit looks at every method that the server's SSH port offers, and says which of them are weak.",
		&snapshot.Repeat{Text: "Anyone can run ssh-audit on a server with SSH.", Command: "ssh-audit localhost", URL: "https://github.com/jtesta/ssh-audit"},
		"The weekly host audit is not switched on for this server, or it has not run yet."},
	// The tests belong to one commit, and stay true for as long as it runs.
	{"gateway", "Authentication (Interlock)", 0,
		"These tests sign in to the gateway and try to pass it without the right role.",
		nil,
		"The automatic checks of the server's repository run these tests on a copy of the gateway, never on the running server."},
}

// Options control one run.
type Options struct {
	Now   func() time.Time
	Sleep func(time.Duration)
}

// Run collects and publishes one snapshot. It returns the snapshot's folder.
func Run(cfg *config.Config, opt Options) (string, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Sleep == nil {
		opt.Sleep = time.Sleep
	}
	wallStart := time.Now()
	cfg.Defaults()
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return "", err
	}
	unlock, err := lock(cfg.StateDir)
	if err != nil {
		return "", err
	}
	defer unlock()

	now := opt.Now().UTC()
	stamp := now.Format(time.RFC3339)
	st := history.Load(cfg.StateDir)
	src := cfg.Sources

	sum := snapshot.Summary{
		Schema: snapshot.Schema, Kind: snapshot.KindLive, GeneratedAt: stamp,
		TargetClass: cfg.TargetClass, SampleInterval: cfg.SampleInterval,
		Collector:        snapshot.Collector{Name: Name, Version: Version, Cost: st.Cost},
		MemoryAccounting: "Available memory is the kernel's MemAvailable estimate, which counts reclaimable cache as available. App memory is each container's cgroup usage less its inactive file cache, as docker stats reports.",
		CPUAccounting:    "CPU is the busy share of all cores together over the interval between two readings, so 1 means every core was busy.",
		Disks:            []snapshot.Disk{},
		Backups:          []snapshot.Backup{},
	}
	series := map[string]float64{}

	// Memory.
	if m, err := host.ReadMemory(src.ProcRoot); err == nil {
		mib := func(k uint64) float64 { return math.Round(float64(k)/1024*10) / 10 }
		sum.MemoryTotalMiB = snapshot.Measure(mib(m.TotalKiB), "MiB", "kernel meminfo", stamp)
		sum.MemoryAvailableMiB = snapshot.Measure(mib(m.AvailableKiB), "MiB", "kernel meminfo", stamp)
		sum.SwapTotalMiB = snapshot.Measure(mib(m.SwapTotalKiB), "MiB", "kernel meminfo", stamp)
		sum.SwapUsedMiB = snapshot.Measure(mib(m.SwapTotalKiB-m.SwapFreeKiB), "MiB", "kernel meminfo", stamp)
		series["memory_available_mib"] = mib(m.AvailableKiB)
		series["swap_used_mib"] = mib(m.SwapTotalKiB - m.SwapFreeKiB)
	} else {
		gap := snapshot.Gap(snapshot.Unavailable, "MiB", "kernel meminfo", "The kernel's memory figures could not be read.")
		sum.MemoryTotalMiB, sum.MemoryAvailableMiB, sum.SwapTotalMiB, sum.SwapUsedMiB = gap, gap, gap, gap
	}

	// CPU: the share since the previous run, or over one second when there
	// is no recent previous reading.
	cores := 0
	cpuGap := snapshot.Gap(snapshot.Unavailable, "share of all cores", "kernel stat", "The kernel's CPU counters could not be read.")
	sum.CPUBusyShare, sum.CPUCores = cpuGap, snapshot.Gap(snapshot.Unavailable, "cores", "kernel stat", "The kernel's CPU counters could not be read.")
	if t1, n, err := host.ReadCPU(src.ProcRoot); err == nil {
		cores = n
		sum.CPUCores = snapshot.Measure(float64(n), "cores", "kernel stat", stamp)
		prev := host.CPUTimes{Busy: st.CPUBusy, Total: st.CPUTotal}
		window := now.Unix() - st.CPUAt
		if st.CPUAt == 0 || window <= 0 || window > 600 {
			opt.Sleep(time.Second)
			prev = t1
			t1, _, err = host.ReadCPU(src.ProcRoot)
			window = 1
		}
		if err == nil {
			if share, ok := host.BusyShare(prev, t1); ok {
				m := snapshot.Measure(math.Round(share*1000)/1000, "share of all cores", "kernel stat", stamp)
				m.WindowSeconds = int(window)
				sum.CPUBusyShare = m
				series["cpu_busy_share"] = *m.Value
			} else {
				sum.CPUBusyShare = snapshot.Gap(snapshot.Unavailable, "share of all cores", "kernel stat",
					"The CPU counters did not advance between two readings, so no share could be worked out.")
			}
			st.CPUBusy, st.CPUTotal, st.CPUAt = t1.Busy, t1.Total, opt.Now().Unix()
		}
	}

	// Load.
	if l, err := host.ReadLoad(src.ProcRoot); err == nil {
		sum.Load1 = snapshot.Measure(l.One, "load", "kernel loadavg", stamp)
		sum.Load5 = snapshot.Measure(l.Five, "load", "kernel loadavg", stamp)
		sum.Load15 = snapshot.Measure(l.Fifteen, "load", "kernel loadavg", stamp)
		if cores > 0 {
			pc := math.Round(l.One/float64(cores)*100) / 100
			sum.Load1PerCore = snapshot.Measure(pc, "load per core", "kernel loadavg", stamp)
			series["load_1m_per_core"] = pc
		} else {
			sum.Load1PerCore = snapshot.Gap(snapshot.Unavailable, "load per core", "kernel loadavg", "The core count could not be read.")
		}
	} else {
		g := snapshot.Gap(snapshot.Unavailable, "load", "kernel loadavg", "The load average could not be read.")
		sum.Load1, sum.Load5, sum.Load15, sum.Load1PerCore = g, g, g, g
	}

	// What only a server that publishes its details shows.
	det := details.Source{Root: src.HostRoot, ProcRoot: src.ProcRoot, SiteApplied: src.SiteApplied, JobResults: src.JobResults,
		StateDir: cfg.StateDir, Guard: guard(cfg), Now: now, Titles: titles(cfg)}
	started, _ := host.StartedAt(src.ProcRoot)
	var starts []int64
	if cfg.Publish.Details {
		starts = det.Starts(started)
		network(&sum, st, src.ProcRoot, now)
		failed, bans, total := det.Live()
		sum.FailedUnits, sum.SSHBannedNow, sum.SSHBannedTotal = &failed, &bans, &total
	}

	// Disks.
	for i, d := range cfg.Disks {
		disk := snapshot.Disk{Label: d.Label}
		if u, err := host.ReadDisk(d.Path); err == nil && u.TotalBytes > 0 {
			gib := func(b uint64) float64 { return math.Round(float64(b)/(1<<30)*100) / 100 }
			share := math.Round(float64(u.UsedBytes)/float64(u.TotalBytes)*1000) / 1000
			disk.UsedShare = snapshot.Measure(share, "share", "statfs", stamp)
			disk.UsedGiB = snapshot.Measure(gib(u.UsedBytes), "GiB", "statfs", stamp)
			disk.TotalGiB = snapshot.Measure(gib(u.TotalBytes), "GiB", "statfs", stamp)
			if u.Inodes > 0 {
				disk.InodesUsedShare = snapshot.Measure(math.Round(float64(u.Inodes-u.InodesFree)/float64(u.Inodes)*1000)/1000, "share", "statfs", stamp)
			} else {
				disk.InodesUsedShare = snapshot.Gap(snapshot.NotMeasured, "share", "statfs", "This filesystem does not count inodes.")
			}
			if i == 0 {
				series["disk_used_share"] = share
			}
		} else {
			g := snapshot.Gap(snapshot.Unavailable, "", "statfs", "The filesystem could not be measured.")
			disk.UsedShare, disk.UsedGiB, disk.TotalGiB, disk.InodesUsedShare = g, g, g, g
		}
		sum.Disks = append(sum.Disks, disk)
	}

	// Containers and apps.
	services := snapshot.Services{
		Schema: snapshot.Schema, Kind: snapshot.KindLive, GeneratedAt: stamp, MeasuredAt: stamp,
		Status: snapshot.Measured, Source: "cgroup v2 and container metadata",
		MemoryAccounting: sum.MemoryAccounting, Apps: []snapshot.App{},
	}
	var apps map[string]string // the app of each Compose service
	var found []host.Container // as Docker names them
	containers, cerr := host.ReadContainers(src.DockerRoot, src.CgroupRoot)
	if src.DockerRoot == "" || cerr != nil {
		services.Status = snapshot.Unavailable
		reason := "Container metadata could not be read."
		g := snapshot.Gap(snapshot.Unavailable, "containers", "cgroup v2", reason)
		sum.ContainersRunning, sum.AppsRunning = g, snapshot.Gap(snapshot.Unavailable, "apps", "container metadata", reason)
		services.Other.MemoryMiB = snapshot.Gap(snapshot.Unavailable, "MiB", "cgroup v2", reason)
		for _, a := range cfg.Apps {
			services.Apps = append(services.Apps, snapshot.App{Name: a.Name, Title: a.Title, Status: snapshot.Unavailable,
				MemoryMiB: snapshot.Gap(snapshot.Unavailable, "MiB", "cgroup v2", reason),
				Restarts:  snapshot.Gap(snapshot.Unavailable, "restarts", "container metadata", reason),
				OOMKills:  snapshot.Gap(snapshot.Unavailable, "kills", "cgroup v2", reason),
				Version:   snapshot.Version{Status: snapshot.VersionUnknown, Reason: reason},
				Limits: snapshot.Limits{
					MemoryMiB: snapshot.Gap(snapshot.Unavailable, "MiB", "container configuration", reason),
					Pids:      snapshot.Gap(snapshot.Unavailable, "processes", "container configuration", reason),
				},
				Declaration: snapshot.Declaration{Status: snapshot.NotDeclared, Reason: reason}})
		}
	} else {
		found = containers
		cfg, containers = publicInventory(cfg, containers)
		apps = appNames(cfg, found, containers)
		var health func(host.Container) details.Health
		if cfg.Publish.Details {
			health = det.HealthReader()
		}
		running := inventoryCounts(cfg, containers, stamp, &services, &sum, health)
		series["containers_running"] = float64(running)
	}

	// Traffic from the proxy's log, per app, with the low-volume rule.
	threshold := cfg.Traffic.LowVolumeThreshold
	if threshold == 0 {
		threshold = traffic.DefaultThreshold
	}
	if threshold < traffic.MinThreshold {
		threshold = traffic.MinThreshold
	}
	ts := traffic.Load(cfg.StateDir)
	if ts.Fresh() {
		// The state is new or was lost: never publish again an hour an
		// earlier snapshot already published.
		if end, ok := publishedTrafficEnd(cfg.OutDir); ok {
			ts.Resume(end)
		}
	}
	readOK := false
	if src.CaddyAccessLog != "" {
		hosts := map[string]string{}
		for _, a := range cfg.Apps {
			for _, h := range a.Hosts {
				hosts[strings.ToLower(h)] = a.Name
			}
		}
		if err := ts.Read(src.CaddyAccessLog, hosts, now); err == nil {
			readOK = true
		} else if !errors.Is(err, fs.ErrNotExist) || ts.LastRead != 0 {
			fmt.Fprintf(os.Stderr, "monitor-collector: proxy log: %v\n", err)
		}
	}
	names := make([]string, len(cfg.Apps))
	for i, a := range cfg.Apps {
		names[i] = a.Name
	}
	trafficDoc, trafficSum := ts.Publish(names, threshold, src.CaddyAccessLog != "", readOK, now)
	if src.CaddyAccessLog != "" && !readOK && ts.LastRead == 0 {
		if _, err := os.Stat(src.CaddyAccessLog); errors.Is(err, fs.ErrNotExist) {
			trafficDoc.Status, trafficDoc.Reason = snapshot.NotMeasured, "The proxy's log does not exist yet."
			for i := range trafficSum {
				trafficSum[i].Status, trafficSum[i].Reason = snapshot.NotMeasured, trafficDoc.Reason
			}
		}
	}
	sum.RequestRate, sum.LatencyP95, sum.ErrorShare = trafficSum[0], trafficSum[1], trafficSum[2]
	if err := ts.Save(); err != nil {
		return "", err
	}

	// Backups.
	sum.BackupsStatus = snapshot.NotPublished
	if cfg.Publish.BackupAge && src.BackupStamps != "" && len(cfg.Backups) > 0 {
		names := make([]string, len(cfg.Backups))
		for i, b := range cfg.Backups {
			names[i] = b.Service
		}
		if ages, err := sources.ReadBackups(src.BackupStamps, names); err == nil {
			sum.BackupsStatus = snapshot.Measured
			for i, a := range ages {
				b := snapshot.Backup{Service: a.Service, LimitHours: cfg.Backups[i].LimitHours}
				if a.Found {
					h := math.Floor(now.Sub(a.Last).Hours())
					if h < 0 {
						h = 0
					}
					b.AgeHours = snapshot.Measure(h, "hours, rounded down", "backup success stamps", stamp)
					b.Fresh = snapshot.B(h < float64(b.LimitHours))
				} else {
					b.AgeHours = snapshot.Gap(snapshot.Unavailable, "hours", "backup success stamps", "No successful backup is recorded.")
					b.Fresh = snapshot.B(false)
				}
				sum.Backups = append(sum.Backups, b)
			}
		} else {
			sum.BackupsStatus = snapshot.Unavailable
		}
	}

	// History.
	st.Add(now, series)
	hist := snapshot.History{
		Schema: snapshot.Schema, Kind: snapshot.KindLive, GeneratedAt: stamp,
		TimeUnit: "Unix seconds, UTC", Source: "the collector's own samples",
		Windows: st.Publish(cfg.SampleInterval),
	}

	// Assurance.
	arch, err := history.OpenArchive(cfg.StateDir)
	if err != nil {
		return "", err
	}
	attempts := arch.LoadAttempts()
	texts := newCatalogues(cfg)
	prints := arch.LoadFingerprints()
	targets := map[string]string{}
	try := func(suite string, configured bool, path string, parse func() (*snapshot.Run, error)) {
		if !configured {
			return
		}
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			attempts[suite] = snapshot.Attempt{At: stamp, Outcome: "no results on the host"}
			delete(prints, suite)
			return
		}
		// An unchanged source was collected already; read it again only
		// when its size or modification time changes.
		fp := ""
		if err == nil {
			fp = fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
			if prev, ok := attempts[suite]; ok && prev.Outcome == "collected" && prints[suite] == fp {
				attempts[suite] = snapshot.Attempt{At: stamp, Outcome: "collected"}
				return
			}
		}
		delete(prints, suite)
		run, err := parse()
		if err != nil {
			attempts[suite] = snapshot.Attempt{At: stamp, Outcome: snapshot.OutcomeRefused, Reason: reasonFor(err)}
			fmt.Fprintf(os.Stderr, "monitor-collector: %s: %v\n", suite, err)
			return
		}
		if cfg.Publish.Details {
			if run.TestedOn == "" {
				run.TestedOn = "this server"
			}
			if run.Started == nil {
				run.Missing = append(run.Missing, snapshot.Missing{Field: "started", Reason: "The check does not record when it began."})
			}
		}
		if err := arch.Put(run); err != nil {
			attempts[suite] = snapshot.Attempt{At: stamp, Outcome: snapshot.OutcomeRefused, Reason: "The run could not be stored."}
			return
		}
		attempts[suite] = snapshot.Attempt{At: stamp, Outcome: "collected"}
		prints[suite] = fp
	}
	catalogue := append([]Suite(nil), Catalogue...)
	for _, x := range src.XCCDF {
		x := x
		known := false
		for _, s := range catalogue {
			known = known || s.ID == x.Suite
		}
		if !known {
			catalogue = append(catalogue, Suite{ID: x.Suite, Title: "OpenSCAP scan", Every: 8 * 24 * time.Hour})
		}
		targets[x.Suite] = x.TargetClass
		results := sources.XCCDFResults(x.Dir)
		try(x.Suite, true, results, func() (*snapshot.Run, error) {
			return sources.ParseXCCDF(sources.XCCDFInput{
				Suite: x.Suite, ResultsPath: results, TargetClass: x.TargetClass,
				ExpectedPath: x.Expected, TailoringPath: x.Tailoring, RuleMapPath: x.RuleMap,
				ExceptionGroups: x.ExceptionGroups, SiteApplied: src.SiteApplied, Arch: x.Arch,
				Texts: texts.get(x.Suite),
			}, now)
		})
	}
	// Which Machine release a check ran under, when the details say so.
	bind := func(r *snapshot.Run, err error) (*snapshot.Run, error) {
		if err == nil && cfg.Publish.Details {
			r.Tool.Version, r.Component.Commit = det.MachineVersion()
		}
		return r, err
	}
	targets["live-state"] = src.LiveStateTargetClass
	try("live-state", src.LiveState != "", src.LiveState, func() (*snapshot.Run, error) {
		return bind(sources.ParseLiveState(src.LiveState, src.LiveStateTargetClass, now))
	})
	targets["conformance"] = cfg.TargetClass
	try("conformance", src.Conformance != "", src.Conformance, func() (*snapshot.Run, error) {
		return bind(sources.ParseConformance(src.Conformance, cfg.TargetClass, now))
	})

	targets["lynis"], targets["docker-host"] = cfg.TargetClass, cfg.TargetClass
	lynis, bench := filepath.Join(src.HostAudit, sources.LynisReport), filepath.Join(src.HostAudit, sources.DockerBench)
	try("lynis", src.HostAudit != "", lynis, func() (*snapshot.Run, error) {
		return sources.ParseLynis(lynis, cfg.TargetClass, now)
	})
	try("docker-host", src.HostAudit != "", bench, func() (*snapshot.Run, error) {
		return sources.ParseDockerBench(bench, cfg.TargetClass, texts.get("docker-host"), now)
	})
	if cfg.Publish.Details {
		targets["container-policy"], targets["ssh"], targets[gatewaySuite] = cfg.TargetClass, cfg.TargetClass, "CI build"
		policy, ssh := filepath.Join(src.HostAudit, sources.ContainerPolicy), filepath.Join(src.HostAudit, sources.SSHAudit)
		try("container-policy", src.HostAudit != "", policy, func() (*snapshot.Run, error) {
			run, err := sources.ParseContainerPolicy(policy, cfg.TargetClass, texts.get("container-policy"), policyService(cfg, found, containers), now)
			if err == nil {
				_, run.Component.Commit = det.MachineVersion()
			}
			return run, err
		})
		try("ssh", src.HostAudit != "", ssh, func() (*snapshot.Run, error) {
			return sources.ParseSSHAudit(ssh, cfg.TargetClass, texts.get("ssh"), now)
		})
		try(gatewaySuite, src.GatewayChecks != "", src.GatewayChecks, func() (*snapshot.Run, error) {
			return sources.ParseGatewayChecks(src.GatewayChecks, now)
		})
	}

	b := snapshot.NewBuilder(det.Guard)
	reuse := loadReuse(cfg, det.Guard, now)
	b.Previous(reuse.dir, reuse.Files)
	index := snapshot.Index{Schema: snapshot.Schema, Kind: snapshot.KindAssuranceIndex, GeneratedAt: stamp, Suites: []snapshot.SuiteEntry{}}
	next, timers := map[string]int64(nil), false
	if cfg.Publish.Details {
		next, timers = det.Due()
	}
	for _, s := range catalogue {
		if s.ID == "ssh" && !cfg.Publish.Details {
			continue
		}
		e := snapshot.SuiteEntry{Suite: s.ID, Title: s.Title, EvidenceKind: snapshot.KindAssuranceRun,
			TargetClass: targets[s.ID], Status: "not yet checked", ExpectedEvery: int(s.Every.Seconds()), Runs: []snapshot.RunRef{},
			About: s.About, Repeat: s.Repeat}
		if a, ok := attempts[s.ID]; ok {
			a := a
			e.LastAttempt = &a
		}
		runs := arch.Entries(s.ID, now)
		if s.ID == gatewaySuite {
			// Only the tests of the commit that runs here say anything of it.
			running := gatewayCommit(containers)
			runs = slices.DeleteFunc(slices.Clone(runs), func(r history.Entry) bool {
				full := arch.Run(s.ID, r.RunID)
				return running == "" || full == nil || full.Component.Commit == nil || *full.Component.Commit != running
			})
		}
		if cfg.Publish.Details {
			e.Catalogue, e.NextDue = texts.publish(b, reuse, s.ID), due(next, s.ID)
		}
		e.Change = cleanChange(arch.Change(s.ID, runs, func() *snapshot.CheckCatalogue { return texts.get(s.ID) }), det.Guard)
		for i, r := range runs {
			ref := snapshot.RunRef{RunID: r.RunID, Completed: r.Completed, Outcome: r.Outcome, Counts: r.Counts,
				Superseded: i > 0, Path: "assurance/" + s.ID + "/" + r.RunID + ".json"}
			// A stored run never changes, so it is encoded once.
			if !b.Reuse(ref.Path, reuse.key("run")) {
				full := arch.Run(s.ID, r.RunID)
				if full == nil {
					return "", fmt.Errorf("the stored run %s could not be read", r.RunID)
				}
				cleanDetails(full, det.Guard, cfg.Publish.Details)
				if err := b.AddKeyed(ref.Path, reuse.key("run"), full); err != nil {
					return "", err
				}
			}
			e.Runs = append(e.Runs, ref)
			if e.LastSuccess == nil && r.Outcome == snapshot.OutcomeCompleted {
				rc := ref
				e.LastSuccess = &rc
				e.TargetClass = r.TargetClass
			}
		}
		if len(e.Runs) > 0 {
			e.Status = "collected"
		} else {
			e.Reason = whyNoRun(s.ID, e.LastAttempt, s.Reason, det, next, timers)
			if s.ID == gatewaySuite && e.LastAttempt != nil && e.LastAttempt.Outcome == "collected" {
				e.Reason = whyNoGatewayRun(containers)
			}
		}
		index.Suites = append(index.Suites, e)
	}
	if err := arch.SaveEntries(); err != nil {
		return "", err
	}
	if err := arch.SaveAttempts(attempts); err != nil {
		return "", err
	}
	if err := arch.SaveFingerprints(prints); err != nil {
		return "", err
	}

	// Deployments.
	deps, err := sources.ParseDeployments(src.DeployHistory, src.DeployJournal, cfg.Publish.ReleaseIDs, now)
	if err != nil {
		fmt.Fprintf(os.Stderr, "monitor-collector: deployments: %v\n", err)
		deps = &snapshot.Deployments{Schema: snapshot.Schema, Kind: snapshot.KindDeployments, GeneratedAt: stamp,
			Status: snapshot.Unavailable, Source: "release switch history and deploy journal",
			ReleaseIDs: "withheld", Deployments: []snapshot.Deployment{}}
	}

	if cfg.Publish.Details {
		cleanContainers(&services, det.Guard)
		owners := map[string]config.App{}
		for _, a := range cfg.Apps {
			owners[a.Name] = a
		}
		for i := range services.Apps {
			describeOwner(owners[services.Apps[i].Name], &services.Apps[i], det.Guard)
		}
		det.Apps = apps
		addDetails(b, reuse, det, starts, started, caddyVersion(containers), deps)
	}

	// Evidence records the operator publishes. The index is always
	// published, so a server without records says so.
	recs := snapshot.Records{Schema: snapshot.Schema, Kind: snapshot.KindRecords, GeneratedAt: stamp,
		Status: "not configured", Reason: "This server publishes no evidence records.", Records: []snapshot.RecordRef{}}
	recordBytes := 0
	var own []sources.Record
	if cfg.Publish.Details {
		own = det.AccessDaily()
	}
	if src.RecordsDir != "" || src.ExternalRecordsDir != "" || len(own) > 0 {
		var list []sources.Record
		refused := 0
		var err error
		if src.RecordsDir != "" {
			list, refused, err = sources.ReadRecords(src.RecordsDir, now)
			// Machine names the folder on every server, and git keeps no empty
			// one, so its absence does not take the server's own record along.
			if len(own) > 0 && errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		}
		if err == nil && src.ExternalRecordsDir != "" {
			// The external folder may not exist yet: the fetcher has not
			// run. That is no records, not a failure of the operator's.
			ext, extRefused, extErr := sources.ReadExternalRecords(src.ExternalRecordsDir, now)
			if extErr != nil && !errors.Is(extErr, fs.ErrNotExist) {
				// An external folder that exists but cannot be read is
				// counted, so the record's absence is never silent.
				fmt.Fprintf(os.Stderr, "monitor-collector: external records: %v\n", extErr)
				extRefused++
			}
			var dup int
			list, dup = sources.MergeRecords(list, ext)
			refused += extRefused + dup
		}
		// An operator's record with the same ID stays, as above.
		list, _ = sources.MergeRecords(list, own)
		if err != nil {
			fmt.Fprintf(os.Stderr, "monitor-collector: records: %v\n", err)
			recs.Status, recs.Reason = snapshot.Unavailable, "The evidence records could not be read."
		} else {
			recs.Status, recs.Reason, recs.Refused = "collected", "", refused
			for _, r := range list {
				// Monitor refuses a published record over the limit, and
				// re-encoding can make a record larger, so the encoded form
				// is what is measured.
				enc, err := json.MarshalIndent(r, "", " ")
				if err != nil || len(enc)+1 > sources.MaxRecordBytes {
					fmt.Fprintf(os.Stderr, "monitor-collector: record %s refused: over the size limit once encoded\n", r.ID)
					recs.Refused++
					continue
				}
				if recordBytes+len(enc) > sources.MaxRecordsBytes {
					fmt.Fprintf(os.Stderr, "monitor-collector: record %s refused: the records' byte budget is spent\n", r.ID)
					recs.Refused++
					continue
				}
				if err := b.Clean(r); err != nil {
					fmt.Fprintf(os.Stderr, "monitor-collector: record %s refused: %v\n", r.ID, err)
					recs.Refused++
					continue
				}
				ref := snapshot.RecordRef{ID: r.ID, Schema: r.Schema, Topic: r.Topic, Category: r.Category,
					Path: "records/" + r.ID + ".json", ObservedAt: r.ObservedAt, Outcome: r.Outcome}
				if r.Schema == sources.CostSchema {
					ref.Topic, ref.Outcome = "cost", r.Status
				}
				if err := b.Add(ref.Path, r); err != nil {
					fmt.Fprintf(os.Stderr, "monitor-collector: record %s refused: %v\n", r.ID, err)
					recs.Refused++
					continue
				}
				recordBytes += len(enc) + 1
				recs.Records = append(recs.Records, ref)
			}
		}
	}
	if err := b.Add("records/index.json", recs); err != nil {
		return "", err
	}

	// The operational timeline.
	tl := timeline.Load(cfg.StateDir)
	tlDoc := snapshot.Timeline{Schema: snapshot.Schema, Kind: snapshot.KindTimeline, GeneratedAt: stamp, Events: []snapshot.Event{}}
	srcState := func(name string, set, ok bool, notSet string) {
		ts := snapshot.TimelineSource{Name: name, Status: "collected"}
		switch {
		case !set:
			ts.Status, ts.Reason = "not recorded", notSet
		case !ok:
			ts.Status, ts.Reason = snapshot.Unavailable, "The source could not be read on the last run."
		}
		tlDoc.Sources = append(tlDoc.Sources, ts)
	}
	switch deps.Status {
	case snapshot.Measured:
		tl.Deploys(deps, now)
		srcState("deploys", true, true, "")
	case snapshot.NotMeasured:
		srcState("deploys", false, false, "This server does not record its deploys for the collector.")
	default:
		srcState("deploys", true, false, "")
	}
	jobsOK := src.JobResults != "" && tl.Jobs(src.JobResults, now)
	srcState("scheduled jobs", src.JobResults != "", jobsOK, "This server does not record its scheduled jobs for the collector.")
	ivOK := false
	if src.Interventions != "" {
		if _, err := os.Stat(src.Interventions); err == nil {
			var cut bool
			ivOK, cut = tl.Interventions(src.Interventions, now)
			srcState("interventions", true, ivOK, "")
			if ivOK && cut {
				tlDoc.Sources[len(tlDoc.Sources)-1].Reason = "Entries older than the last 4 MiB of the ledger were not read."
			}
		} else {
			srcState("interventions", false, false, "No interventions ledger exists on this server yet.")
		}
	} else {
		srcState("interventions", false, false, "This server does not keep an interventions ledger.")
	}
	if services.Status == snapshot.Measured {
		tl.AppVersions(appRevisions(cfg, containers), cfg.Publish.ReleaseIDs, now)
		srcState("app versions", true, true, "")
	} else {
		srcState("app versions", true, false, "")
	}
	tl.Prune(now)
	tlDoc.Events = tl.Publish(now, cfg.Publish.ReleaseIDs)
	if err := tl.Save(); err != nil {
		return "", err
	}

	for _, f := range []struct {
		name string
		v    any
	}{{"timeline.json", tlDoc}, {"traffic.json", trafficDoc}, {"summary.json", sum}, {"history.json", hist}, {"services.json", services}, {"deployments.json", deps}, {"assurance/index.json", index}} {
		if err := b.Add(f.name, f.v); err != nil {
			return "", err
		}
	}
	out, err := b.Publish(cfg.OutDir, now, Name+" "+Version, cfg.KeepSnapshots)
	if err != nil {
		reuse.forget() // so that a file that could not be linked is built again
		return "", err
	}
	if err := reuse.save(b.Published()); err != nil {
		return out, err
	}

	// Record this run's cost for the next snapshot to publish.
	if cpu, rss, err := host.SelfCost(); err == nil {
		st.Cost = &snapshot.CollectorCost{Run: "previous", CPUMillis: math.Round(cpu*10) / 10,
			MaxRSSMiB: math.Round(rss*10) / 10, WallMillis: math.Round(float64(time.Since(wallStart).Microseconds())/100) / 10,
			MeasuredAt: opt.Now().UTC().Format(time.RFC3339)}
	}
	if err := st.Save(cfg.StateDir); err != nil {
		return out, err
	}
	return out, nil
}

// appSummaries fills services.json and returns how many app groups and
// containers are running. An explicit role limits the app count to application
// groups. Config validation requires all groups to declare roles together.
func appSummaries(cfg *config.Config, cs []host.Container, stamp string, out *snapshot.Services, health func(host.Container) details.Health) (int, int) {
	byService := map[string]int{}
	for i, a := range cfg.Apps {
		for _, s := range a.Services {
			byService[s] = i
		}
	}
	type acc struct {
		running, total int
		mem            uint64
		memReads       int
		restarts, ooms uint64
		oomReads       int
	}
	countContainer := func(a *acc, c host.Container) {
		a.total++
		a.restarts += uint64(c.Restarts)

		if !c.Running {
			return
		}
		a.running++
		if c.HasOOMKills {
			a.ooms += c.OOMKills
			a.oomReads++
		}
		if c.HasMemory {
			a.mem += c.MemoryBytes
			a.memReads++
		}
	}
	killsFor := func(a acc) snapshot.Metric {
		if a.running == 0 {
			return snapshot.Gap(snapshot.NotMeasured, "kills", "cgroup v2", "No running container has a current memory counter.")
		}
		if a.oomReads != a.running {
			return snapshot.Gap(snapshot.Unavailable, "kills", "cgroup v2", "The memory kill counter was unavailable for one or more running containers.")
		}
		return snapshot.Measure(float64(a.ooms), "kills", "cgroup v2", stamp)
	}
	memory := func(a acc, emptyReason string) snapshot.Metric {
		if a.running == 0 {
			return snapshot.Gap(snapshot.NotMeasured, "MiB", "cgroup v2", emptyReason)
		}
		if a.memReads != a.running {
			return snapshot.Gap(snapshot.Unavailable, "MiB", "cgroup v2", "Memory could not be read for every running container.")
		}
		mib := math.Round(float64(a.mem)/(1<<20)*10) / 10
		return snapshot.Measure(mib, "MiB", "cgroup v2", stamp)
	}
	accs := make([]acc, len(cfg.Apps))
	mine := make([][]host.Container, len(cfg.Apps))
	var other acc
	running := 0
	for _, c := range cs {
		if c.Running {
			running++
		}
		i, ok := byService[c.Service]
		if !ok || (cfg.ComposeProject != "" && c.Project != cfg.ComposeProject) {
			countContainer(&other, c)
			continue
		}
		mine[i] = append(mine[i], c)
		countContainer(&accs[i], c)
	}
	appsRunning := 0
	for i, a := range cfg.Apps {
		x := accs[i]
		app := snapshot.App{Name: a.Name, Title: a.Title, ContainersRunning: x.running, ContainersTotal: x.total}
		switch {
		case x.total == 0:
			app.Status = "not found"
		case x.running == 0:
			app.Status = "not running"
		default:
			app.Status = "running"
			if a.Role == "" || a.Role == config.RoleApplication {
				appsRunning++
			}
		}
		app.MemoryMiB = memory(x, "No container in this app is running.")
		if x.total > 0 {
			app.Restarts = snapshot.Measure(float64(x.restarts), "restarts", "container metadata", stamp)
			app.OOMKills = killsFor(x)
		} else {
			app.Restarts = snapshot.Gap(snapshot.Unavailable, "restarts", "container metadata", "The app has no container on this host.")
			app.OOMKills = snapshot.Gap(snapshot.Unavailable, "kills", "cgroup v2", "The app has no container on this host.")
		}
		describeApp(cfg, a, mine[i], &app, stamp, health)
		out.Apps = append(out.Apps, app)
	}
	out.Other.ContainersTotal = &other.total
	out.Other.ContainersRunning = other.running
	if other.total > 0 {
		restarts := snapshot.Measure(float64(other.restarts), "restarts", "container metadata", stamp)
		kills := killsFor(other)
		out.Other.Restarts, out.Other.OOMKills = &restarts, &kills
	}
	out.Other.MemoryMiB = memory(other, "No other container is running.")
	return appsRunning, running
}

// reasonFor turns a parse error into a fixed public sentence. The error
// itself may name a path, so it goes only to the collector's own log.
func reasonFor(err error) string {
	switch {
	case errors.Is(err, bounded.ErrTooLarge):
		return "The results were larger than the collector accepts."
	case errors.Is(err, sources.ErrMalformed):
		return "The results were not in the expected format."
	case errors.Is(err, fs.ErrPermission):
		return "The collector was not allowed to read the results."
	}
	return "The results could not be read."
}

// serverNames are the forms of the server's name that no file may hold. A short
// name does not count when it is a word of letters alone, such as "server", or a
// part of the name of one of Machine's jobs, such as "cis-scan" in
// vps-cis-scan. The published texts have such words on every server, so a
// server with one as its name could never publish a snapshot.
func serverNames(h string) []string {
	short, _, dotted := strings.Cut(h, ".")
	var out []string
	if dotted {
		out = append(out, h)
	}
	low := strings.ToLower(short)
	if strings.Trim(low, "abcdefghijklmnopqrstuvwxyz") == "" {
		return out
	}
	for job := range sources.JobTitles {
		if strings.Contains("-"+job+"-", "-"+low+"-") {
			return out
		}
	}
	return append(out, short)
}

// guard builds the leak check from this host's identifiers.
func guard(cfg *config.Config) snapshot.Guard {
	var lits []string
	if h, err := os.Hostname(); err == nil {
		lits = append(lits, serverNames(h)...)
	}
	lits = append(lits, host.Addresses(cfg.Sources.ProcRoot)...)
	if cfg.Sources.MachineID != "" {
		if data, err := bounded.ReadFile(cfg.Sources.MachineID, 128); err == nil {
			if id := strings.TrimSpace(string(data)); id != "" {
				lits = append(lits, id)
			}
		}
	}
	generic := map[string]bool{}
	for _, g := range cfg.GenericAccounts {
		generic[g] = true
	}
	if cfg.Sources.PasswdFile != "" {
		if data, err := bounded.ReadFile(cfg.Sources.PasswdFile, 1<<20); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				f := strings.Split(sc.Text(), ":")
				if len(f) < 3 {
					continue
				}
				uid, err := strconv.Atoi(f[2])
				if err == nil && uid >= 1000 && uid < 65534 && !generic[f[0]] {
					lits = append(lits, f[0])
				}
			}
		}
	}
	return snapshot.Guard{Literals: lits}
}

// snapshotNameRe is the shape of a snapshot folder's name.
var snapshotNameRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z$`)

// publishedTrafficEnd is the latest window end in the traffic.json of every
// snapshot kept under out_dir, so a newest snapshot without traffic figures
// (the log unreadable, say) cannot hide an hour an older one published.
func publishedTrafficEnd(outDir string) (time.Time, bool) {
	entries, err := os.ReadDir(filepath.Join(outDir, "snapshots"))
	if err != nil {
		return time.Time{}, false
	}
	// Snapshot folders, newest first; the 100 newest are enough, since the
	// collector keeps far fewer.
	var names []string
	for _, e := range entries {
		if e.IsDir() && snapshotNameRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if len(names) > 100 {
		names = names[:100]
	}
	var end time.Time
	for _, name := range names {
		p := filepath.Join(outDir, "snapshots", name, "traffic.json")
		if info, err := os.Lstat(p); err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := bounded.ReadFile(p, snapshot.MaxFileBytes)
		if err != nil {
			continue
		}
		var tr struct {
			Windows []struct {
				To string `json:"to"`
			} `json:"windows"`
		}
		if json.Unmarshal(data, &tr) != nil {
			continue
		}
		for _, w := range tr.Windows {
			if t, err := time.Parse(time.RFC3339, w.To); err == nil && t.After(end) {
				end = t
			}
		}
	}
	return end, !end.IsZero()
}

// inventoryCounts keeps private roles in the catalogue. Expose only whether
// the running app count used those roles or counted every named group.
func inventoryCounts(cfg *config.Config, containers []host.Container, stamp string, services *snapshot.Services, sum *snapshot.Summary, health func(host.Container) details.Health) int {
	apps, running := appSummaries(cfg, containers, stamp, services, health)
	roles := len(cfg.Apps) > 0 && cfg.Apps[0].Role != ""
	sum.ApplicationRolesUsed = &roles
	sum.ContainersRunning = snapshot.Measure(float64(running), "containers", "container metadata", stamp)
	sum.AppsRunning = snapshot.Measure(float64(apps), "apps", "container metadata", stamp)
	return running
}
