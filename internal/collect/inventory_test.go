package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

func TestInventoryCoverage(t *testing.T) {
	for _, mode := range []string{"groups", "roles", "partial", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			cfg := fixtureConfig(t)
			if mode != "groups" {
				for i := range cfg.Apps {
					cfg.Apps[i].Role = config.RoleInfrastructure
				}
				cfg.Apps[0].Role = config.RoleObservability
				cfg.Apps[1].Role = config.RoleApplication
			}
			if mode == "partial" || mode == "unknown" {
				cfg.Sources.DockerRoot = t.TempDir()
				for i, text := range []string{`{"State":{"Running":true}}`, `{"State":{}}`} {
					dir := filepath.Join(cfg.Sources.DockerRoot, "containers", strings.Repeat(string(rune('a'+i)), 64))
					if err := os.MkdirAll(dir, 0700); err != nil {
						t.Fatal(err)
					}
					if mode == "partial" && i == 1 {
						continue
					}
					if err := os.WriteFile(filepath.Join(dir, "config.v2.json"), []byte(text), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			out := run(t, cfg, fixedNow)
			var m snapshot.Summary
			var v snapshot.Services
			readJSON(t, filepath.Join(out, "summary.json"), &m)
			readJSON(t, filepath.Join(out, "services.json"), &v)
			if mode == "partial" || mode == "unknown" {
				if m.ApplicationRolesUsed != nil || v.Status != snapshot.Unavailable || m.ContainersRunning.Value != nil || m.AppsRunning.Value != nil {
					t.Fatal("incomplete scan counted")
				}
				return
			}
			want := 2.0
			if mode == "roles" {
				want = 1
			}
			if m.ApplicationRolesUsed == nil || *m.ApplicationRolesUsed != (mode == "roles") || *m.AppsRunning.Value != want || *m.ContainersRunning.Value != 4 || v.Other.ContainersRunning != 1 {
				t.Fatal("wrong inventory totals")
			}
		})
	}
}
