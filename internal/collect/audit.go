package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/details"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
)

// suiteUnits are the services that run each suite on a server.
var suiteUnits = map[string]string{
	"cis-host": "vps-cis-scan.service", "live-state": "vps-conformance.service", "conformance": "vps-conformance.service",
	"lynis": "vps-host-audit.service", "docker-host": "vps-host-audit.service",
	"container-policy": "vps-host-audit.service", "ssh": "vps-host-audit.service",
}

const gatewaySuite = "gateway"

// catalogues reads each suite's texts from the release at most once, and only
// when something needs them.
type catalogues struct {
	dir  string
	read map[string]*snapshot.CheckCatalogue
}

func newCatalogues(cfg *config.Config) *catalogues {
	c := &catalogues{read: map[string]*snapshot.CheckCatalogue{}}
	if cfg.Publish.Details {
		c.dir = cfg.Sources.Catalogue
	}
	return c
}

func (c *catalogues) path(suite string) string { return filepath.Join(c.dir, suite+".json") }

func (c *catalogues) has(suite string) bool {
	if c.dir == "" {
		return false
	}
	_, err := os.Stat(c.path(suite))
	return err == nil
}

// get returns the texts, or nil when the release has none for this suite.
func (c *catalogues) get(suite string) *snapshot.CheckCatalogue {
	if t, ok := c.read[suite]; ok {
		return t
	}
	c.read[suite] = nil
	if c.has(suite) {
		t, err := sources.LoadCatalogue(c.dir, suite)
		if err != nil {
			fmt.Fprintf(os.Stderr, "monitor-collector: the texts of %s: %v\n", suite, err)
		}
		c.read[suite] = t
	}
	return c.read[suite]
}

// publish adds the suite's texts and returns their path, or "".
func (c *catalogues) publish(b *snapshot.Builder, r *reuse, suite string) string {
	if !c.has(suite) {
		return ""
	}
	rel := "catalogue/" + suite + ".json"
	key := r.key(details.Fingerprint(c.path(suite)))
	if !b.Reuse(rel, key) {
		t := c.get(suite)
		if t == nil {
			return ""
		}
		x := *t
		x.Schema, x.Kind = snapshot.Schema, snapshot.KindCatalogue
		if err := b.AddKeyed(rel, key, &x); err != nil {
			fmt.Fprintf(os.Stderr, "monitor-collector: %v\n", err)
			return ""
		}
	}
	b.Optional(rel)
	return rel
}

// policyService gives each container the name that services.json has for its
// Compose service, or "". found and named are the containers as Docker names
// them and as services.json does, in the same order.
func policyService(cfg *config.Config, found, named []host.Container) func(string) string {
	names := map[string]string{}
	for i, c := range found {
		names[strings.TrimPrefix(c.Name, "/")] = named[i].Service
	}
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(cfg.ComposeProject) + `-(.+)-[0-9]{1,3}$`)
	known := titles(cfg)
	return func(container string) string {
		if n := names[container]; n != "" {
			return n
		}
		if m := re.FindStringSubmatch(container); m != nil && known[m[1]] != "" {
			return m[1]
		}
		return ""
	}
}

// gatewayCommit is the commit of the gateway that runs here, or "".
func gatewayCommit(cs []host.Container) string {
	for _, c := range cs {
		if c.Service == "auth" && c.Running && strings.TrimSuffix(c.Source, ".git") == "https://github.com/backbar-dev/interlock" {
			return c.Revision
		}
	}
	return ""
}

// whyNoRun says why a suite has nothing to show, and when it runs next.
func whyNoRun(suite string, a *snapshot.Attempt, fallback string, det details.Source, next map[string]int64, known bool) string {
	unit := suiteUnits[suite]
	if a != nil && a.Reason != "" {
		return a.Reason // there are results, and they were refused
	}
	if unit == "" || !known {
		return fallback
	}
	if _, on := next[unit]; !on {
		return "This check is not switched on for this server."
	}
	if det.LastFailed(unit) {
		return "The last run of this check gave no usable result."
	}
	return "This check has not run on this server yet."
}

// describeOwner adds what the server's owner says of an app in the inventory.
func describeOwner(a config.App, app *snapshot.App, g snapshot.Guard) {
	text := func(s string) *string {
		if s == "" || !g.Text("note", s) {
			return nil
		}
		return &s
	}
	app.Purpose = text(a.Purpose)
	for _, x := range []struct {
		from *config.Applies
		to   **snapshot.Applies
	}{{a.Backup, &app.Backup}, {a.Identity, &app.Identity}} {
		*x.to = &snapshot.Applies{Note: snapshot.S("The server's settings do not say whether this applies.")}
		if x.from != nil {
			*x.to = &snapshot.Applies{Applies: x.from.Applies, Note: text(x.from.Note)}
		}
	}
}

func due(next map[string]int64, suite string) *string {
	if t := next[suiteUnits[suite]]; t > 0 {
		return snapshot.S(time.Unix(t, 0).UTC().Format(time.RFC3339))
	}
	return nil
}
