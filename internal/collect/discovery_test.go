package collect

import (
	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"testing"
)

func TestRuntimeCatalogue(t *testing.T) {
	cfg := &config.Config{ComposeProject: "deploy", Apps: []config.App{{Name: "monitor", Title: "Monitor", Services: []string{"monitor"}}}}
	cs := []host.Container{{Project: "deploy", Service: "monitor", Running: true}, {Project: "deploy", Service: "website", Running: true}, {Project: "deploy", Service: "website"}, {Project: "elsewhere", Service: "monitor", Running: true}, {Name: "my_worker", Running: true}, {Project: "deploy", Service: "interlock-internal", Running: true}}
	check := func(rows []host.Container, want, other int) {
		t.Helper()
		c, r := publicInventory(cfg, rows)
		var s snapshot.Services
		appSummaries(c, r, "2026-12-14T00:00:00Z", &s, nil)
		if len(s.Apps) != want || *s.Other.ContainersTotal != other {
			t.Fatalf("got %d groups, %d other", len(s.Apps), *s.Other.ContainersTotal)
		}
		total := other
		for _, a := range s.Apps {
			total += a.ContainersTotal
			if a.Name == "website" && (a.ContainersTotal != 2 || a.ContainersRunning != 1) {
				t.Fatal("replicas lost")
			}
		}
		if total != len(rows) {
			t.Fatal("lost or double-counted containers")
		}
	}
	check(cs, 1, 5)
	cfg.Publish.AllContainers = true
	check(cs, 5, 0)
	check(cs[:1], 1, 0)
	if len(cfg.Apps) != 1 || cs[3].Project != "elsewhere" || cs[4].Service != "" {
		t.Fatal("mutated input")
	}
}
