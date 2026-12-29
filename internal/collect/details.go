package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/details"
	"github.com/backbar-dev/monitor-collector/internal/history"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// reuse remembers what the last snapshot's files were built from, so that a
// file whose sources have not changed is linked, not built again.
type reuse struct {
	path  string
	dir   string // the last snapshot's folder
	base  string
	day   string
	Files map[string]snapshot.Cached
}

// loadReuse reads the private state. Every key holds the collector's
// version, the settings and the leak check's own list, so a change in any of
// them builds every file again.
func loadReuse(cfg *config.Config, g snapshot.Guard, now time.Time) *reuse {
	r := &reuse{path: filepath.Join(cfg.StateDir, "published.json"), Files: map[string]snapshot.Cached{}}
	settings, _ := json.Marshal(cfg)
	h := sha256.New()
	for _, s := range append([]string{Version, string(settings)}, g.Literals...) {
		fmt.Fprintf(h, "%d:%s", len(s), s)
	}
	r.day = now.UTC().Format("2006-01-02")
	r.base = hex.EncodeToString(h.Sum(nil)[:16])
	target, err := os.Readlink(filepath.Join(cfg.OutDir, "current"))
	if err != nil || filepath.Dir(target) != "snapshots" || !snapshotNameRe.MatchString(filepath.Base(target)) {
		return r
	}
	data, err := bounded.ReadFile(r.path, 1<<20)
	if err != nil || json.Unmarshal(data, &r.Files) != nil {
		r.Files = map[string]snapshot.Cached{}
		return r
	}
	r.dir = filepath.Join(cfg.OutDir, target)
	return r
}

func (r *reuse) key(source string) string { return r.base + "|" + source }

func (r *reuse) save(files map[string]snapshot.Cached) error {
	data, err := json.Marshal(files)
	if err != nil {
		return err
	}
	if err := os.WriteFile(r.path+".tmp", data, 0o600); err != nil {
		return err
	}
	return os.Rename(r.path+".tmp", r.path)
}

func (r *reuse) forget() { os.Remove(r.path) }

// addDetails adds the optional files. A file that fails its checks is
// replaced by one that says so, and never stops the snapshot.
func addDetails(b *snapshot.Builder, r *reuse, s details.Source, starts []int64, started int64, caddy string, deps *snapshot.Deployments) {
	for _, f := range []struct {
		name, kind, key string
		build           func() any
	}{
		{"system.json", snapshot.KindSystem, s.SystemKey(started, caddy), func() any { return s.System(started, caddy) }},
		{"packages.json", snapshot.KindPackages, s.PackagesKey(), func() any { return s.Packages() }},
		{"updates.json", snapshot.KindUpdates, s.UpdatesKey(starts, deps), func() any { return s.Updates(starts, deps) }},
		{"jobs.json", snapshot.KindJobs, s.JobsKey(), func() any { return s.Jobs() }},
		{"vulnerabilities.json", snapshot.KindVulnerabilities, s.VulnerabilitiesKey(), func() any { return s.Vulnerabilities() }},
	} {
		b.Optional(f.name)
		// Each new day too: whether a run of apt was cut short, for one,
		// depends on the time.
		key := r.key(r.day + f.key)
		if b.Reuse(f.name, key) {
			continue
		}
		if err := b.AddKeyed(f.name, key, f.build()); err != nil {
			fmt.Fprintf(os.Stderr, "monitor-collector: %v\n", err)
			h := snapshot.NewHead(f.kind, s.Now.UTC().Format(time.RFC3339), "the collector")
			h.Status, h.Reason = snapshot.Unavailable, "The collector withheld this file because it did not pass the check that every published file passes."
			if err := b.Add(f.name, h); err != nil {
				fmt.Fprintf(os.Stderr, "monitor-collector: %v\n", err)
			}
		}
	}
}

// cleanDetails removes each check's own words unless the server publishes
// its details, and always when the leak check would refuse them.
func cleanDetails(r *snapshot.Run, g snapshot.Guard, publish bool) {
	refused := 0
	for i := range r.Results {
		// Docker's benchmark words its own titles.
		if !g.Text("title", r.Results[i].Title) {
			r.Results[i].Title = "Check " + r.Results[i].ID
		}
		if s := r.Results[i].Service; s != "" && !g.Text("service", s) {
			r.Results[i].Service = "another container"
		}
		if d := r.Results[i].Detail; d != nil && (!publish || !g.Text("detail", *d)) {
			r.Results[i].Detail = nil
			refused++
		}
	}
	if publish {
		r.Withheld = strings.TrimSpace(strings.Replace(r.Withheld, sources.DetailWithheld, "", 1))
		if refused > 0 {
			r.Withheld += fmt.Sprintf(" Details left out because they could name an address or an account: %d.", refused)
		}
	}
}

// cleanContainers removes what the leak check would refuse of an image or an
// account, so that one container cannot stop the snapshot.
func cleanContainers(s *snapshot.Services, g snapshot.Guard) {
	image := func(i *snapshot.AppImage) *snapshot.AppImage {
		if i == nil || !g.Text("name", i.Name) {
			return nil
		}
		x := *i
		if x.Tag != nil && !g.Text("tag", *x.Tag) {
			x.Tag = nil
		}
		if x.Version != nil && !g.Text("version", *x.Version) {
			x.Version = nil
		}
		if x.CommitURL != nil && !g.Text("commit_url", *x.CommitURL) {
			x.CommitURL = nil
		}
		return &x
	}
	confined := func(h *snapshot.Hardening) {
		if h == nil {
			return
		}
		if h.User != nil && !g.Text("user", *h.User) {
			h.User = nil
		}
		if !g.Text("apparmor", h.AppArmor) {
			h.AppArmor = "custom"
		}
	}
	for i := range s.Apps {
		a := &s.Apps[i]
		a.Image = image(a.Image)
		confined(a.Hardening)
		for j := range a.Containers {
			a.Containers[j].Image = image(a.Containers[j].Image)
			confined(a.Containers[j].Hardening)
		}
	}
}

func titles(cfg *config.Config) map[string]string {
	out := map[string]string{}
	for _, a := range cfg.Apps {
		for _, s := range a.Services {
			out[s] = a.Title
		}
	}
	return out
}

func caddyVersion(cs []host.Container) string {
	for _, c := range cs {
		if c.Service == "caddy" && c.Running {
			return c.Version
		}
	}
	return ""
}

// network adds the outside traffic: a total since the last start, and the
// rate since the previous run.
func network(sum *snapshot.Summary, st *history.State, procRoot string, now time.Time) {
	const src, rate, total = "kernel network counters", "KiB per second", "GiB since the last start"
	t, err := host.ReadTraffic(procRoot)
	if err != nil {
		why := "The kernel's network counters could not be read."
		a, b := snapshot.Gap(snapshot.Unavailable, rate, src, why), snapshot.Gap(snapshot.Unavailable, total, src, why)
		sum.NetworkReceivedRate, sum.NetworkSentRate, sum.NetworkReceived, sum.NetworkSent = &a, &a, &b, &b
		return
	}
	stamp := now.UTC().Format(time.RFC3339)
	gib := func(v uint64) *snapshot.Metric {
		m := snapshot.Measure(math.Round(float64(v)/(1<<30)*100)/100, total, src, stamp)
		return &m
	}
	sum.NetworkReceived, sum.NetworkSent = gib(t.Received), gib(t.Sent)
	window := now.Unix() - st.NetAt
	if st.NetAt > 0 && window > 0 && window <= 600 && t.Received >= st.NetReceived && t.Sent >= st.NetSent {
		per := func(v uint64) *snapshot.Metric {
			m := snapshot.Measure(math.Round(float64(v)/1024/float64(window)*10)/10, rate, src, stamp)
			m.WindowSeconds = int(window)
			return &m
		}
		sum.NetworkReceivedRate, sum.NetworkSentRate = per(t.Received-st.NetReceived), per(t.Sent-st.NetSent)
	} else {
		g := snapshot.Gap(snapshot.NotMeasured, rate, src, "A rate needs two readings close together, and there is only one so far.")
		sum.NetworkReceivedRate, sum.NetworkSentRate = &g, &g
	}
	st.NetReceived, st.NetSent, st.NetAt = t.Received, t.Sent, now.Unix()
}

var (
	userRe       = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]{0,31}(?::[a-z0-9_][a-z0-9_-]{0,31})?$`)
	capabilityRe = regexp.MustCompile(`^(?:CAP_)?[A-Z_]{2,40}$`)
	profileRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,59}$`)
)

// describeContainers lists an app's containers, and repeats the main one's
// image, confinement and health on the app itself.
func describeContainers(main host.Container, mine []host.Container, app *snapshot.App, health func(host.Container) details.Health) {
	for _, c := range mine {
		x := snapshot.AppContainer{Service: c.Service, Main: c.ID == main.ID, Running: c.Running,
			Image: details.Image(c.Ref, c.Source, c.Revision, c.Version), Hardening: hardening(c)}
		h := health(c)
		x.Health, x.HealthAt, x.HealthReason = details.Text(h.Status), details.Text(h.At), h.Reason
		if x.Main {
			app.Image, app.Hardening, app.Health = x.Image, x.Hardening, x.Health
			app.HealthAt, app.HealthReason, app.IdentityReason = x.HealthAt, x.HealthReason, h.IdentityReason
			if h.Identity != "" {
				app.IdentityCheck = &snapshot.IdentityCheck{Mode: h.Identity, ReportedAt: h.IdentityAt}
			}
		}
		app.Containers = append(app.Containers, x)
	}
	slices.SortStableFunc(app.Containers, func(a, b snapshot.AppContainer) int {
		if a.Main != b.Main {
			if a.Main {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Service, b.Service)
	})
}

// appNames gives each Compose service of the server's own project the name
// of its app's row. before and after are the containers as Docker names them
// and as the catalogue does, in the same order.
func appNames(cfg *config.Config, before, after []host.Container) map[string]string {
	row := map[string]string{}
	for _, a := range cfg.Apps {
		for _, s := range a.Services {
			row[s] = a.Name
		}
	}
	out := map[string]string{}
	for i, c := range before {
		if n := row[after[i].Service]; n != "" && c.Service != "" && (cfg.ComposeProject == "" || c.Project == cfg.ComposeProject) {
			out[c.Service] = n
		}
	}
	return out
}

func hardening(c host.Container) *snapshot.Hardening {
	if !c.HostOK {
		return nil
	}
	caps := func(in []string) []string {
		out := []string{}
		for _, x := range in {
			if x = strings.ToUpper(x); capabilityRe.MatchString(x) && len(out) < 50 {
				out = append(out, x)
			}
		}
		return out
	}
	user, _, _ := strings.Cut(c.User, ":")
	h := &snapshot.Hardening{RunsAsRoot: user == "" || user == "0" || user == "root", Privileged: c.Host.Privileged,
		HostNetwork: c.Host.NetworkMode == "host", CapabilitiesDropped: caps(c.Host.CapDrop), CapabilitiesAdded: caps(c.Host.CapAdd),
		AppArmor: "none", Seccomp: "default"}
	if userRe.MatchString(c.User) {
		h.User = snapshot.S(c.User)
	}
	if profileRe.MatchString(c.AppArmor) {
		h.AppArmor = c.AppArmor
	} else if c.AppArmor != "" {
		h.AppArmor = "custom" // confined, by a profile whose name is not shown
	}
	for _, o := range c.Host.SecurityOpt {
		if v, ok := strings.CutPrefix(strings.Replace(o, ":", "=", 1), "seccomp="); ok {
			if h.Seccomp = "custom"; v == "unconfined" {
				h.Seccomp = v
			}
		}
	}
	if h.Privileged {
		h.Seccomp = "unconfined"
	}
	return h
}
