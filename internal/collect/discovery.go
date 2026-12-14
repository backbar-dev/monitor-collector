package collect

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/host"
)

var nonSlug = regexp.MustCompile("[^a-z0-9-]+")

// publicInventory builds a per-sample catalogue. Only the copies use the
// synthetic service keys, so replicas, limits and revisions all agree.
func publicInventory(cfg *config.Config, cs []host.Container) (*config.Config, []host.Container) {
	if !cfg.Publish.AllContainers {
		return cfg, cs
	}
	out := *cfg
	out.Apps = slices.Clone(cfg.Apps)
	rows := slices.Clone(cs)
	used := map[string]bool{}
	mapped := map[string]bool{}
	for _, a := range cfg.Apps {
		used[a.Name] = true
		for _, s := range a.Services {
			used[s] = true
			mapped[s] = true
		}
	}
	type group struct{ project, service, standalone string }
	members := map[group][]int{}
	for i, c := range rows {
		if (cfg.ComposeProject == "" || cfg.ComposeProject == c.Project) && mapped[c.Service] {
			continue
		}
		k := group{project: c.Project, service: c.Service}
		if c.Service == "" {
			k.standalone = c.Name
			if k.standalone == "" {
				k.standalone = fmt.Sprintf("container-%x", sha256.Sum256([]byte(c.ID)))[:20]
			}
		}
		members[k] = append(members[k], i)
	}
	for k, indexes := range members {
		raw := k.service
		if raw == "" {
			raw = k.standalone
		} else if k.project != "" && k.project != cfg.ComposeProject {
			raw = k.project + "-" + raw
		}
		name := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(raw), "-"), "-")
		if name == "" || name[0] < 'a' || name[0] > 'z' {
			name = "container-" + name
		}
		// Qualify non-canonical names and other namespaces deterministically.
		if name != raw || len(name) > 40 || used[name] || k.service == "" || k.project != cfg.ComposeProject {
			digest := sha256.Sum256([]byte(k.project + "\x00" + k.service + "\x00" + k.standalone))
			prefix := name[:min(27, len(name))]
			name = fmt.Sprintf("%s-%x", prefix, digest[:6])
			for n := 1; used[name]; n++ {
				name = fmt.Sprintf("%s-%x-%d", prefix[:min(20, len(prefix))], digest[:6], n)
			}
		}
		used[name] = true
		a := config.App{Name: name, Title: name, Services: []string{name}}
		if len(cfg.Apps) > 0 && cfg.Apps[0].Role != "" {
			a.Role = config.RoleInfrastructure
		}
		out.Apps = append(out.Apps, a)
		for _, i := range indexes {
			rows[i].Project = cfg.ComposeProject
			rows[i].Service = name
		}
	}
	slices.SortFunc(out.Apps[len(cfg.Apps):], func(a, b config.App) int { return strings.Compare(a.Name, b.Name) })
	return &out, rows
}
