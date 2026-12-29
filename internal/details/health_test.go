package details

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/host"
)

const cid, begun = "c1", "2026-12-06T09:00:00.123456789Z"

func healthOf(t *testing.T, age time.Duration, change func(rec, row map[string]any), c host.Container) Health {
	t.Helper()
	s := source(t)
	row := map[string]any{"id": cid, "started": begun, "health": "healthy", "identity": "enforce",
		"identity_at": now.Add(-age - time.Second).Format(time.RFC3339Nano)}
	at := now.Add(-age).Unix()
	rec := map[string]any{"schema": RecordSchema, "time": at, "timers": []any{}, "failed": []string{},
		"containers": []any{row}, "containers_at": at, "every": 300}
	if change != nil {
		change(rec, row)
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	put(t, s, s.record(statusFile)[len(s.Root):], string(b))
	return s.HealthReader()(c)
}

func TestHealthComesFromTheRecord(t *testing.T) {
	c := host.Container{ID: cid, StartedAt: begun, Running: true}
	h := healthOf(t, time.Minute, nil, c)
	if h.Status != "healthy" || h.At != "2026-12-06T11:59:00Z" || h.Reason != "" || h.Identity != "enforce" ||
		h.IdentityAt != "2026-12-06T11:58:59Z" || h.IdentityReason != "" {
		t.Fatalf("%+v", h)
	}
	for _, v := range []string{"starting", "unhealthy"} {
		if h := healthOf(t, 0, func(_, row map[string]any) { row["health"] = v }, c); h.Status != v {
			t.Errorf("%s: %+v", v, h)
		}
	}
	// One missed reading is allowed: twice the interval and five minutes.
	if h := healthOf(t, 14*time.Minute, nil, c); h.Status != "healthy" {
		t.Errorf("14 minutes: %+v", h)
	}
	if h := healthOf(t, 60*time.Minute, func(rec, _ map[string]any) { rec["every"] = 3600 }, c); h.Status != "healthy" {
		t.Errorf("an hourly reading: %+v", h)
	}
}

func TestHealthIsUnknownWithAReason(t *testing.T) {
	up := host.Container{ID: cid, StartedAt: begun, Running: true}
	for name, x := range map[string]struct {
		age    time.Duration
		change func(rec, row map[string]any)
		c      host.Container
		why    string
	}{
		"an old record":        {16 * time.Minute, nil, up, "too old"},
		"no answer":            {0, func(rec, _ map[string]any) { rec["containers"] = nil }, up, "Docker did not answer"},
		"no interval":          {0, func(rec, _ map[string]any) { delete(rec, "every") }, up, "could not be read"},
		"no reading time":      {0, func(rec, _ map[string]any) { delete(rec, "containers_at") }, up, "too old"},
		"a future reading":     {0, func(rec, _ map[string]any) { rec["containers_at"] = now.Add(time.Hour).Unix() }, up, "could not be read"},
		"no health check":      {0, func(_, row map[string]any) { row["health"], row["identity"] = "none", nil }, up, "no health check"},
		"an unknown word":      {0, func(_, row map[string]any) { row["health"] = "splendid" }, up, "could not be read"},
		"stopped":              {0, nil, host.Container{ID: cid, StartedAt: begun}, "not running"},
		"another container":    {0, nil, host.Container{ID: "c2", StartedAt: begun, Running: true}, "since this container started"},
		"started again since":  {0, nil, host.Container{ID: cid, StartedAt: "2026-12-06T09:00:01Z", Running: true}, "since this container started"},
		"no start time at all": {0, func(_, row map[string]any) { row["started"] = "" }, host.Container{ID: cid, Running: true}, "since this container started"},
	} {
		h := healthOf(t, x.age, x.change, x.c)
		if h.Status+h.At+h.Identity+h.IdentityAt != "" || !strings.Contains(h.Reason, x.why) || h.IdentityReason == "" {
			t.Errorf("%s: %+v", name, h)
		}
	}
	s := source(t)
	if h := s.HealthReader()(up); h.Status != "" || h.Reason != "The server has not recorded this yet." {
		t.Errorf("no record: %+v", h)
	}
}

func TestIdentityIsUnknownWithAReason(t *testing.T) {
	c := host.Container{ID: cid, StartedAt: begun, Running: true}
	for name, x := range map[string]struct {
		key string
		v   any
		why string
	}{
		"no line":         {"identity", nil, "does not report"},
		"an unknown mode": {"identity", "strict", "does not report"},
		"no time":         {"identity_at", "", "no usable time"},
		"the zero time":   {"identity_at", "0001-01-01T00:00:00Z", "no usable time"},
		"a future time":   {"identity_at", "2026-12-06T13:00:00Z", "no usable time"},
		"an old report":   {"identity_at", "2026-12-06T11:40:00Z", "too old"},
	} {
		h := healthOf(t, 0, func(_, row map[string]any) { row[x.key] = x.v }, c)
		if h.Status != "healthy" || h.Identity+h.IdentityAt != "" || !strings.Contains(h.IdentityReason, x.why) {
			t.Errorf("%s: %+v", name, h)
		}
	}
}

// Until its first health check has finished, an app has had no chance to
// report the mode.
func TestAStartingAppHasNotReportedYet(t *testing.T) {
	h := healthOf(t, 0, func(_, row map[string]any) { row["health"], row["identity"], row["identity_at"] = "starting", nil, nil },
		host.Container{ID: cid, StartedAt: begun, Running: true})
	if h.Status != "starting" || h.Identity != "" || h.IdentityReason != "The app's first health check has not finished yet." {
		t.Errorf("%+v", h)
	}
}
