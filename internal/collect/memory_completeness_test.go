package collect

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

func TestMemoryRequiresEveryRunningContainer(t *testing.T) {
	const stamp = "2026-12-12T06:00:00Z"
	const mib = 1 << 20
	group := config.App{Name: "website", Title: "Website", Services: []string{"website"}}
	cfg := &config.Config{ComposeProject: "deploy", Apps: []config.App{group}}
	measured := host.Container{Running: true, HasMemory: true, MemoryBytes: 2 * mib}
	measuredZero := host.Container{Running: true, HasMemory: true}
	missing := host.Container{Running: true}
	stopped := host.Container{HasMemory: true, MemoryBytes: 8 * mib}
	tests := []struct {
		name       string
		containers []host.Container
		status     string
		memoryMiB  float64
	}{
		{name: "empty", status: snapshot.NotMeasured},
		{name: "stopped", containers: []host.Container{stopped}, status: snapshot.NotMeasured},
		{name: "complete", containers: []host.Container{measured, measured}, status: snapshot.Measured, memoryMiB: 4},
		{name: "measured zero", containers: []host.Container{measuredZero}, status: snapshot.Measured},
		{name: "ignore stopped", containers: []host.Container{stopped, measured}, status: snapshot.Measured, memoryMiB: 2},
		{name: "partial", containers: []host.Container{measured, missing}, status: snapshot.Unavailable},
		{name: "zero with missing member", containers: []host.Container{measuredZero, missing}, status: snapshot.Unavailable},
		{name: "all unavailable", containers: []host.Container{missing, missing}, status: snapshot.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := []host.Container{}
			running := 0
			for _, narrow := range tt.containers {
				named, unlisted := narrow, narrow
				named.Project, named.Service = "deploy", "website"
				unlisted.Project, unlisted.Service = "different-test-scope", "private-test-container"
				cs = append(cs, named, unlisted)
				if narrow.Running {
					running++
				}
			}
			const appsWhenRunning = 1
			wantApps := 0
			if running > 0 {
				wantApps = appsWhenRunning
			}
			var services snapshot.Services
			gotApps, gotRunning := appSummaries(cfg, cs, stamp, &services, nil)
			if gotApps != wantApps || gotRunning != 2*running {
				t.Fatalf("app/container counts = %d/%d, want %d/%d", gotApps, gotRunning, wantApps, 2*running)
			}
			if len(services.Apps) != 1 || services.Apps[0].ContainersRunning != running || services.Other.ContainersRunning != running {
				t.Fatalf("incorrect group coverage, got %+v", services)
			}
			for _, got := range []struct {
				name   string
				metric snapshot.Metric
			}{
				{name: "named", metric: services.Apps[0].MemoryMiB},
				{name: "Other", metric: services.Other.MemoryMiB},
			} {
				m := got.metric
				if m.Status != tt.status {
					t.Errorf("%s: memory status = %q, want %q", got.name, m.Status, tt.status)
				}
				if m.Unit != "MiB" || m.Source != "cgroup v2" {
					t.Errorf("%s: incorrect unit or source in %+v", got.name, m)
				}
				if tt.status == snapshot.Measured {
					if m.Value == nil || *m.Value != tt.memoryMiB || m.MeasuredAt != stamp {
						t.Errorf("%s: wanted measured %g MiB at %s, got %+v", got.name, tt.memoryMiB, stamp, m)
					}
				} else if m.Value != nil || m.MeasuredAt != "" || m.Reason == "" {
					t.Errorf("%s: nonmeasurement must retain its reason without a value or measurement time, got %+v", got.name, m)
				}
			}
			raw, err := json.Marshal(services)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "private-test-container") || strings.Contains(string(raw), "different-test-scope") {
				t.Fatal("the public snapshot named a container or project outside the catalogue")
			}
		})
	}
}

func TestOtherContainerCounters(t *testing.T) {
	const stamp = "2026-12-12T06:00:00Z"
	cfg := &config.Config{ComposeProject: "deploy", Apps: []config.App{{Name: "website", Title: "Website", Services: []string{"website"}}}}
	cs := []host.Container{
		{Project: "deploy", Service: "website", Running: true, Restarts: 19},
		{Project: "deploy", Service: "private-name", Running: true, Restarts: 3, HasOOMKills: true, OOMKills: 1},
		{Project: "private-project", Service: "website", Restarts: 2},
	}
	var services snapshot.Services
	appSummaries(cfg, cs, stamp, &services, nil)
	o := services.Other
	if o.ContainersRunning != 1 || o.ContainersTotal == nil || *o.ContainersTotal != 2 || o.Restarts == nil || o.Restarts.Value == nil || *o.Restarts.Value != 5 || o.OOMKills == nil || o.OOMKills.Value == nil || *o.OOMKills.Value != 1 {
		t.Fatalf("incorrect anonymous totals: %+v", o)
	}
	b, err := json.Marshal(o)
	if err != nil || strings.Contains(string(b), "private") || strings.Contains(string(b), "website") {
		t.Fatal("unexpected identifying data in aggregate")
	}
}

func TestPartialMemoryEvents(t *testing.T) {
	for _, complete := range []bool{false, true} {
		cfg := &config.Config{Apps: []config.App{{Name: "website", Services: []string{"website"}}}}
		cs := []host.Container{}
		for _, service := range []string{"website", "unknown"} {
			cs = append(cs, host.Container{Service: service, Running: true, HasOOMKills: true}, host.Container{Service: service, Running: true, HasOOMKills: complete})
		}
		var v snapshot.Services
		appSummaries(cfg, cs, "2026-12-12T06:00:00Z", &v, nil)
		for _, m := range []snapshot.Metric{v.Apps[0].OOMKills, *v.Other.OOMKills} {
			if complete && (m.Value == nil || *m.Value != 0 || m.Status != snapshot.Measured) || !complete && (m.Value != nil || m.Status != snapshot.Unavailable) {
				t.Fatal(m)
			}
		}
	}
}
