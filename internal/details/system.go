package details

import (
	"encoding/csv"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

const (
	rebootRequired = "/run/reboot-required"
	rebootPackages = "/run/reboot-required.pkgs"
	osRelease      = "/usr/lib/os-release"
	distroInfo     = "/usr/share/distro-info/ubuntu.csv"
	machineRepo    = "https://github.com/backbar-dev/machine"
)

var (
	kernelRe      = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9][0-9A-Za-z.+_-]{0,60}$`)
	kernelImageRe = regexp.MustCompile(`^linux-image-(?:unsigned-)?([0-9]+\.[0-9]+\.[0-9]+-[0-9]+[0-9A-Za-z.+-]*)$`)
	dateRe        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	digitsRe      = regexp.MustCompile(`\d+`)
	upstreamRe    = regexp.MustCompile(`^(?:\d+:)?([0-9][0-9A-Za-z.]*)`)
)

// parts are the platform's components that are packages.
var parts = []struct{ name, title, pkg string }{
	{"docker", "Docker Engine", "docker-ce"},
	{"containerd", "containerd", "containerd.io"},
	{"compose", "Docker Compose", "docker-compose-plugin"},
	{"openssh", "OpenSSH server", "openssh-server"},
}

// restart reads Ubuntu's two marker files. Only a marker that is not there
// means that no restart is needed; any other error leaves it unknown.
func (s Source) restart() snapshot.RestartNeeded {
	st, err := os.Stat(s.path(rebootRequired))
	needed := err == nil
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return snapshot.RestartNeeded{Needed: &needed, Packages: []string{}}
	case err != nil:
		return snapshot.RestartNeeded{}
	}
	r := snapshot.RestartNeeded{Needed: &needed, Since: snapshot.S(st.ModTime().UTC().Format(time.RFC3339))}
	data, err := bounded.ReadFile(s.path(rebootPackages), 64<<10)
	if err != nil {
		return r
	}
	r.Packages = []string{}
	seen := map[string]bool{}
	for _, l := range strings.Fields(string(data)) {
		if nameRe.MatchString(l) && !seen[l] && len(seen) < 100 {
			seen[l] = true
			r.Packages = append(r.Packages, l)
		}
	}
	sort.Strings(r.Packages)
	return r
}

func (s Source) os() *snapshot.OS {
	data, err := bounded.ReadFile(s.path(osRelease), 16<<10)
	if err != nil {
		return nil
	}
	f := map[string]string{}
	for _, l := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			f[k] = strings.Trim(v, `"`)
		}
	}
	pretty := strings.TrimPrefix(f["PRETTY_NAME"], f["NAME"]+" ")
	if !wordRe.MatchString(f["NAME"]) || !wordRe.MatchString(pretty) || !nameRe.MatchString(f["VERSION_CODENAME"]) {
		return nil
	}
	o := &snapshot.OS{Name: f["NAME"], Version: pretty, Codename: f["VERSION_CODENAME"]}
	info, err := bounded.Open(s.path(distroInfo), 1<<20)
	if err != nil {
		return o
	}
	defer info.Close()
	r := csv.NewReader(info)
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil || len(rows) == 0 {
		return o
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	get := func(row []string, h string) string {
		if i, ok := col[h]; ok && i < len(row) {
			return row[i]
		}
		return ""
	}
	for _, row := range rows[1:] {
		if get(row, "series") != o.Codename {
			continue
		}
		// A long-term release has a date of its own for servers.
		for _, h := range []string{"eol-server", "eol"} {
			if d := get(row, h); dateRe.MatchString(d) {
				o.SupportEnds = snapshot.S(d)
				break
			}
		}
	}
	return o
}

// newerKernel compares two kernel releases by their numbers.
func newerKernel(a, b string) bool {
	x, y := digitsRe.FindAllString(a, -1), digitsRe.FindAllString(b, -1)
	for i := 0; i < len(x) && i < len(y); i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return len(x) > len(y)
}

// SystemKey changes when system.json would.
func (s Source) SystemKey(started int64, caddy string) string {
	return Fingerprint(s.path(dpkgStatus), s.path(rebootRequired), s.path(rebootPackages), s.path(osRelease), s.path(distroInfo),
		s.record(packagesRecord), s.record(imagesFile), s.SiteApplied) + strconv.FormatInt(started, 10) + caddy
}

// System is what the server is built from. caddy is the proxy's version as
// its image's label gives it.
func (s Source) System(started int64, caddy string) snapshot.System {
	d := snapshot.System{Head: snapshot.NewHead(snapshot.KindSystem, s.stamp(), "operating system files and the package database"),
		Components: []snapshot.SystemComponent{}, StartedAt: s.unix(started), Restart: s.restart()}
	d.MeasuredAt = s.stamp()
	if d.Restart.Needed == nil {
		d.Miss("restart", "Whether the server needs a restart could not be read.")
	} else if d.Restart.Packages == nil {
		d.Miss("restart.packages", "The list of the packages that ask for a restart could not be read.")
	}
	if d.OS = s.os(); d.OS == nil {
		d.Miss("os", "The operating system's name could not be read.")
	} else if d.OS.SupportEnds == nil {
		d.Miss("os.support_ends", "The date could not be read from Ubuntu's table of support dates.")
	}
	if d.StartedAt == nil {
		d.Miss("started_at", "The kernel's start time could not be read.")
	}
	if data, err := bounded.ReadFile(s.ProcRoot+"/sys/kernel/osrelease", 256); err == nil {
		d.Kernel.Running = match(kernelRe, strings.TrimSpace(string(data)))
	}
	if d.Kernel.Running == nil {
		d.Miss("kernel.running", "The running kernel's version could not be read.")
	}
	installed := map[string]string{}
	newest := ""
	list, _, err := ReadPackages(s.path(dpkgStatus))
	if err != nil {
		d.Miss("components", "The package database could not be read, so only what runs in a container is listed.")
	} else {
		for _, p := range list {
			installed[p.Name] = p.Version
			if m := kernelImageRe.FindStringSubmatch(p.Name); m != nil && (newest == "" || newerKernel(m[1], newest)) {
				newest = m[1]
			}
		}
	}
	if d.Kernel.Installed = match(kernelRe, newest); d.Kernel.Installed == nil {
		d.Miss("kernel.installed", "No kernel could be read from the package database.")
	}
	for _, c := range parts {
		if m := upstreamRe.FindStringSubmatch(installed[c.pkg]); m != nil {
			d.Components = append(d.Components, snapshot.SystemComponent{Name: c.name, Title: c.title, Version: m[1], Source: "package " + c.pkg})
		}
	}
	if labelRe.MatchString(caddy) {
		d.Components = append(d.Components, snapshot.SystemComponent{Name: "caddy", Title: "Caddy", Version: strings.TrimPrefix(caddy, "v"), Source: "image label"})
	} else {
		d.Miss("components.caddy", "No running Caddy container names its version.")
	}
	s.machine(&d)
	var rec packageRecord
	if _, err := s.readRecord(packagesRecord, &rec); err == nil && rec.Policy != nil {
		p := &snapshot.UpdatesPolicy{Automatic: rec.Policy.Automatic, Sources: []string{}, AutomaticRestart: rec.Policy.Restart,
			RestartTime: match(clockRe, rec.Policy.RestartTime), RestartTimeZone: "UTC"}
		for _, o := range rec.Policy.Sources {
			if wordRe.MatchString(o) && len(p.Sources) < 20 {
				p.Sources = append(p.Sources, o)
			}
		}
		d.Policy = p
	} else {
		d.Miss("updates_policy", "The server has not recorded how it installs updates yet.")
	}
	return d
}

func (s Source) machine(d *snapshot.System) {
	m := &snapshot.Machine{}
	why := "The server has not recorded which Machine release it applied."
	data, err := bounded.ReadFile(s.SiteApplied, 128)
	if err == nil {
		if m.AppliedCommit = match(commitRe, strings.TrimSpace(string(data))); m.AppliedCommit != nil {
			m.CommitURL = CommitURL(machineRepo, *m.AppliedCommit)
			if st, err := os.Stat(s.SiteApplied); err == nil {
				m.AppliedAt = snapshot.S(st.ModTime().UTC().Format(time.RFC3339))
			}
		}
	}
	if m.AppliedCommit == nil {
		if !errors.Is(err, fs.ErrNotExist) {
			why = "The server's record of the applied Machine release could not be read."
		}
		d.Miss("machine", why)
		return
	}
	d.Machine = m
	var rec imagesRecord
	_, err = s.readRecord(imagesFile, &rec)
	if err != nil {
		d.Miss("machine.release", "The server's record of its Machine release could not be read.")
		return
	}
	m.Release, m.DeployedCommit = match(releaseRe, rec.Machine.Release), match(commitRe, rec.Machine.Deployed)
	if m.Release == nil {
		d.Miss("machine.release", "The applied commit is not known to be a published Machine release.")
	}
}

// MachineVersion is the applied Machine release, or the start of its commit.
func (s Source) MachineVersion() (version, commit *string) {
	var d snapshot.System
	s.machine(&d)
	if d.Machine == nil {
		return nil, nil
	}
	if d.Machine.Release != nil {
		return d.Machine.Release, d.Machine.AppliedCommit
	}
	return snapshot.S((*d.Machine.AppliedCommit)[:12]), d.Machine.AppliedCommit
}
