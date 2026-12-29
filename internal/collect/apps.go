package collect

import (
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
)

var (
	revisionRe = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	imageIDRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// primary picks the container that speaks for an app: the one whose
// Compose service is the app's name (the web-facing service is named after
// the app's folder), preferring a running one. Only when the app has no
// such container is the first configured service with a container used,
// and own is then false: that container's image belongs to another service.
func primary(a config.App, mine []host.Container) (c host.Container, own, ok bool) {
	for _, running := range []bool{true, false} {
		for _, x := range mine {
			if x.Service == a.Name && (x.Running || !running) {
				return x, true, true
			}
		}
	}
	for _, running := range []bool{true, false} {
		for _, want := range a.Services {
			for _, x := range mine {
				if x.Service == want && (x.Running || !running) {
					return x, false, true
				}
			}
		}
	}
	return host.Container{}, false, false
}

// appVersion is the app's release, published only when the operator
// publishes release identifiers.
func appVersion(c host.Container, publish bool) snapshot.Version {
	if !publish {
		return snapshot.Version{Status: snapshot.VersionWithheld, Reason: "This server does not publish release identifiers."}
	}
	v := snapshot.Version{Status: snapshot.VersionPublished}
	if revisionRe.MatchString(c.Revision) {
		v.Revision = snapshot.S(c.Revision[:min(12, len(c.Revision))])
	}
	if imageIDRe.MatchString(c.Image) {
		v.Image = snapshot.S(c.Image[:len("sha256:")+12])
	}
	if v.Revision == nil && v.Image == nil {
		return snapshot.Version{Status: snapshot.VersionUnknown, Reason: "The app's image names no revision the collector recognises."}
	}
	if v.Revision == nil {
		v.Reason = "The app's image names no source revision."
	}
	return v
}

// appLimits are the limits the app's primary container is configured with.
func appLimits(c host.Container, stamp string) snapshot.Limits {
	if !c.HostOK {
		why := "The container's configuration could not be read."
		return snapshot.Limits{
			MemoryMiB: snapshot.Gap(snapshot.Unavailable, "MiB", "container configuration", why),
			Pids:      snapshot.Gap(snapshot.Unavailable, "processes", "container configuration", why),
		}
	}
	h := c.Host
	l := snapshot.Limits{
		ReadOnlyRoot:           snapshot.B(h.ReadonlyRootfs),
		NoNewPrivileges:        snapshot.B(false),
		AllCapabilitiesDropped: snapshot.B(false),
	}
	if h.Memory > 0 {
		l.MemoryMiB = snapshot.Measure(math.Round(float64(h.Memory)/(1<<20)*10)/10, "MiB", "container configuration", stamp)
	} else {
		l.MemoryMiB = snapshot.Gap(snapshot.NotSet, "MiB", "container configuration", "The app's configuration sets no memory limit.")
	}
	if h.PidsLimit != nil && *h.PidsLimit > 0 {
		l.Pids = snapshot.Measure(float64(*h.PidsLimit), "processes", "container configuration", stamp)
	} else {
		l.Pids = snapshot.Gap(snapshot.NotSet, "processes", "container configuration", "The app's configuration sets no process limit.")
	}
	for _, o := range h.SecurityOpt {
		if o == "no-new-privileges" || o == "no-new-privileges:true" || o == "no-new-privileges=true" {
			l.NoNewPrivileges = snapshot.B(true)
		}
	}
	for _, c := range h.CapDrop {
		if strings.EqualFold(c, "ALL") {
			l.AllCapabilitiesDropped = snapshot.B(true)
		}
	}
	return l
}

// startedAt is the container's last start, in UTC to the second, or nil.
func startedAt(c host.Container, now time.Time) *string { return dockerTime(c.StartedAt, now) }

// dockerTime is one of Docker's times in UTC to the second, or nil when it
// is unset (Docker writes the zero time) or in the future.
func dockerTime(s string, now time.Time) *string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.Year() < 2000 || t.After(now.Add(5*time.Minute)) {
		return nil
	}
	return snapshot.S(t.UTC().Format(time.RFC3339))
}

// appRevisions is each app's running revision, cut to 12 characters, for
// the timeline's private record of updates; it is never published unless
// release identifiers are.
func appRevisions(cfg *config.Config, cs []host.Container) map[string]string {
	out := map[string]string{}
	for _, a := range cfg.Apps {
		var mine []host.Container
		for _, c := range cs {
			for _, s := range a.Services {
				if c.Service == s && (cfg.ComposeProject == "" || c.Project == cfg.ComposeProject) {
					mine = append(mine, c)
				}
			}
		}
		if c, _, ok := primary(a, mine); ok && revisionRe.MatchString(c.Revision) {
			out[a.Name] = c.Revision[:min(12, len(c.Revision))]
		}
	}
	return out
}

// describeApp fills an app's version, limits, declaration and start time
// from its primary container.
func describeApp(cfg *config.Config, a config.App, mine []host.Container, app *snapshot.App, stamp string) {
	c, own, ok := primary(a, mine)
	if !ok {
		why := "The app has no container on this host."
		app.Version = snapshot.Version{Status: snapshot.VersionUnknown, Reason: why}
		app.Limits = snapshot.Limits{
			MemoryMiB: snapshot.Gap(snapshot.Unavailable, "MiB", "container configuration", why),
			Pids:      snapshot.Gap(snapshot.Unavailable, "processes", "container configuration", why),
		}
		app.Declaration = snapshot.Declaration{Status: snapshot.NotDeclared, Reason: why}
		return
	}
	app.Version = appVersion(c, cfg.Publish.ReleaseIDs)
	app.Limits = appLimits(c, stamp)
	if cfg.Publish.Details {
		describeContainers(c, mine, app)
	}
	now, _ := time.Parse(time.RFC3339, stamp)
	switch {
	case !c.Running:
		// A stopped main container is not running, never refused.
		app.Declaration = snapshot.Declaration{Status: snapshot.NotRunning,
			Reason: "The app's main container is not running, so its declaration is not shown."}
		app.LastSeen = dockerTime(c.FinishedAt, now)
	case !own:
		app.Declaration = snapshot.Declaration{Status: snapshot.NotDeclared,
			Reason: "The app has no container named after it, so its declaration is not read."}
		app.StartedAt = startedAt(c, now)
	default:
		app.Declaration = sources.ParseDeclaration(c.Declaration, c.DeclarationTooLarge, a.Name)
		app.StartedAt = startedAt(c, now)
		app.IdentityCheck = identityCheck(c, now)
	}
}

// MaxHealthOutput bounds the healthcheck output read for the identity mode,
// and IdentityFreshFor is how old the newest healthcheck may be.
const (
	MaxHealthOutput  = 4 << 10
	IdentityFreshFor = 15 * time.Minute
)

var identityLineRe = regexp.MustCompile(`^gateway-assertion=(off|warn|enforce)$`)

// identityCheck is the signed-identity mode the main container's newest
// healthcheck run printed, on a line of its own (Circuit's contract), or
// nil. Nothing else from the output is kept.
func identityCheck(c host.Container, now time.Time) *snapshot.IdentityCheck {
	if !c.Running || c.HealthOutput == "" || len(c.HealthOutput) > MaxHealthOutput {
		return nil
	}
	at := dockerTime(c.HealthEnd, now)
	if at == nil {
		return nil
	}
	// A report older than a few healthcheck intervals no longer describes
	// the running app: the healthcheck may have stopped.
	if t, err := time.Parse(time.RFC3339, *at); err != nil || now.Sub(t) > IdentityFreshFor {
		return nil
	}
	mode := ""
	for _, line := range strings.Split(c.HealthOutput, "\n") {
		m := identityLineRe.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
		if m == nil {
			continue
		}
		if mode != "" {
			return nil // more than one line: no answer
		}
		mode = m[1]
	}
	if mode == "" {
		return nil
	}
	return &snapshot.IdentityCheck{Mode: mode, ReportedAt: *at}
}
