package collect

// Reviewer's shared helpers for the C15, C16 and C18 tests. They are written
// against the design (design/collector.md) and the real formats of the
// sources, not against the implementation. Published files are read as
// generic JSON, because the design names no Go types for the new files.
//
// Three fixture choices depend on formats the design does not pin down. Each
// is one constant or function here, so that the builder can correct the
// fixture without touching an assertion:
//
//   - rvJobFile / rvJobUnit: vps-job-result (vps-base-template) writes
//     job-results/<unit>.json with the full systemd unit name, so the backup
//     job's file is backup.service.json and its "unit" is "backup.service".
//   - rvInterventionTime and rvKnownInterventionKind: the design names "the
//     eight known kinds" without listing them, and does not say whether
//     "time" is Unix seconds or RFC 3339.
//   - rvEvidenceRecord / rvCostRecord: the record templates follow
//     backbar-examples evidence/record-1.schema.json and the field list in
//     design/monitor.md.

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/config"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

// rvRun runs one collection and checks the invariants every published
// snapshot must hold, whatever the test is about.
func rvRun(t *testing.T, cfg *config.Config, now time.Time) string {
	t.Helper()
	out := run(t, cfg, now)
	rvCheckSnapshot(t, out, now, cfg.Publish.ReleaseIDs)
	return out
}

// rvReleasePrefixes are the fixture releases' 12-character prefixes, which
// the owner allows in deployments.json and timeline.json once the operator
// has chosen to publish release IDs, and nowhere else.
var rvReleasePrefixes = map[string]bool{"1111111111": true, "2222222222": true, "3333333333": true}
var rvReleaseFiles = map[string]bool{"deployments.json": true, "timeline.json": true}

// rvCheckSnapshot checks that every file is in the manifest with its hash,
// is JSON, holds nothing from the base fixtures' forbidden list, never
// carries a value beside a status other than measured, never gives a gap
// without a reason, and never dates anything more than five minutes after
// the run.
func rvCheckSnapshot(t *testing.T, out string, now time.Time, releaseIDs bool) {
	t.Helper()
	var man snapshot.Manifest
	readJSON(t, filepath.Join(out, "manifest.json"), &man)
	listed := map[string]bool{"manifest.json": true}
	for _, f := range man.Files {
		data, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(f.Path)))
		if err != nil {
			t.Errorf("the manifest names %s, which cannot be read: %v", f.Path, err)
			continue
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(data)) != f.Size {
			t.Errorf("%s does not match its manifest entry", f.Path)
		}
		listed[f.Path] = true
	}
	rvWalk(t, out, func(rel string, data []byte) {
		if !listed[rel] {
			t.Errorf("%s is published but not listed in the manifest", rel)
		}
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Errorf("%s is not JSON: %v", rel, err)
			return
		}
		for _, f := range forbidden {
			if releaseIDs && rvReleasePrefixes[f] && rvReleaseFiles[rel] {
				continue
			}
			if strings.Contains(string(data), f) {
				t.Errorf("%s contains the forbidden fixture value %q", rel, f)
			}
		}
		rvCheckValues(t, rel, "$", v, now)
	})
}

// Keys whose string values are times.
var rvTimeKeys = map[string]bool{
	"generated_at": true, "measured_at": true, "at": true, "first_at": true,
	"observed_at": true, "started_at": true, "from": true, "to": true,
}

func rvCheckValues(t *testing.T, file, at string, v any, now time.Time) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		st, hasStatus := x["status"].(string)
		_, hasValue := x["value"]
		_, hasUnit := x["unit"]
		if hasStatus && hasValue && hasUnit {
			val := x["value"]
			if st == snapshot.Measured {
				f, ok := val.(float64)
				if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
					t.Errorf("%s %s: status measured with the value %v", file, at, val)
				}
			} else {
				if val != nil {
					t.Errorf("%s %s: status %q carries the value %v; a gap must be null", file, at, st, val)
				}
				if r, _ := x["reason"].(string); strings.TrimSpace(r) == "" {
					t.Errorf("%s %s: status %q is given without a reason", file, at, st)
				}
			}
		}
		for k, c := range x {
			if s, ok := c.(string); ok && rvTimeKeys[k] {
				if ts, err := time.Parse(time.RFC3339, s); err == nil && ts.After(now.Add(5*time.Minute)) {
					t.Errorf("%s %s.%s = %s is later than the run (%s)", file, at, k, s, now.Format(time.RFC3339))
				}
			}
			rvCheckValues(t, file, at+"."+k, c, now)
		}
	case []any:
		for i, c := range x {
			rvCheckValues(t, file, at+"["+itoa(i)+"]", c, now)
		}
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// rvWalk calls fn for every regular file under root, with its path relative
// to root in slash form.
func rvWalk(t *testing.T, root string, fn func(rel string, data []byte)) {
	t.Helper()
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		fn(filepath.ToSlash(rel), data)
		return nil
	})
}

// rvNoNeedles fails when any needle appears, case-insensitively, in any file
// under root. Gzip files are also checked decompressed, so that compression
// in the private state cannot hide a stored value.
func rvNoNeedles(t *testing.T, root, what string, needles []string) {
	t.Helper()
	rvWalk(t, root, func(rel string, data []byte) {
		texts := [][]byte{data}
		if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
			if zr, err := gzip.NewReader(bytes.NewReader(data)); err == nil {
				if plain, err := io.ReadAll(io.LimitReader(zr, 256<<20)); err == nil {
					texts = append(texts, plain)
				}
			}
		}
		for _, text := range texts {
			low := bytes.ToLower(text)
			for _, n := range needles {
				if bytes.Contains(low, []byte(strings.ToLower(n))) {
					t.Errorf("%s: %s holds %q", what, rel, n)
				}
			}
		}
	})
}

// rvDoc reads one published JSON file as a generic object.
func rvDoc(t *testing.T, out, rel string) map[string]any {
	t.Helper()
	var v map[string]any
	readJSON(t, filepath.Join(out, filepath.FromSlash(rel)), &v)
	return v
}

// rvObj, rvList, rvStr and rvNum read generic JSON without panicking.
func rvObj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func rvList(v any) []any         { l, _ := v.([]any); return l }
func rvStr(v any) string         { s, _ := v.(string); return s }
func rvNum(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

// rvMetric returns a Metric's value (nil for null) and status.
func rvMetric(m any) (*float64, string) {
	o := rvObj(m)
	if o == nil {
		return nil, ""
	}
	st := rvStr(o["status"])
	if f, ok := o["value"].(float64); ok {
		return &f, st
	}
	return nil, st
}

// ---- Containers ----------------------------------------------------------

// rvCtr is one container folder under <docker_root>/containers/<id>/.
type rvCtr struct {
	ID         string
	Service    string
	Running    bool
	StartedAt  string
	FinishedAt string // Docker's State.FinishedAt; empty means the zero time
	Image      string
	Labels     map[string]string
	HostConfig *string // the raw hostconfig.json; nil leaves the file out
}

func rvID(c byte) string { return string(c) + strings.Repeat("0", 63) }

const (
	rvRevMonitor = "0123456789abcdef0123456789abcdef01234567"
	rvRevCaddy   = "fedcba9876543210fedcba9876543210fedcba98"
	rvImgMonitor = "sha256:" + "4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f"
	rvImgCaddy   = "sha256:" + "5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e"
)

// rvHostConfig is a hardened container's hostconfig.json, with the fields a
// real one carries that must never be read: binds, DNS servers, extra hosts
// and the log path.
const rvHostConfig = `{"Binds":["/srv/secret-mount-alpha:/data:rw"],"NetworkMode":"deploy_monitor_proxy",
"Memory":268435456,"MemoryReservation":0,"PidsLimit":128,"ReadonlyRootfs":true,
"SecurityOpt":["no-new-privileges:true"],"CapDrop":["ALL"],"CapAdd":null,
"Dns":["198.51.100.53"],"ExtraHosts":["db-internal-alpha:192.0.2.44"],
"LogConfig":{"Type":"json-file","Config":{"path":"/var/lib/docker/containers/x/x-json.log"}},
"Tmpfs":{"/tmp":"rw,noexec,nosuid,size=16m"}}`

func rvS(s string) *string { return &s }

// rvBaseCtrs mirrors the five fixture containers (so the cgroup fixtures
// still join), with versions, start times and host configs added.
func rvBaseCtrs() []rvCtr {
	return []rvCtr{
		{ID: rvID('a'), Service: "monitor", Running: true, StartedAt: "2026-12-06T09:00:00.123456789Z",
			Image: rvImgMonitor, Labels: map[string]string{"org.opencontainers.image.revision": rvRevMonitor},
			HostConfig: rvS(rvHostConfig)},
		{ID: rvID('b'), Service: "caddy", Running: true, StartedAt: "2026-12-06T08:00:00Z",
			Image: rvImgCaddy, Labels: map[string]string{"org.opencontainers.image.revision": rvRevCaddy},
			HostConfig: rvS(rvHostConfig)},
		{ID: rvID('c'), Service: "website-builder", Running: true, StartedAt: "2026-12-06T08:00:01Z",
			Image: "sha256:" + strings.Repeat("6d", 32), HostConfig: rvS(rvHostConfig)},
		{ID: rvID('d'), Service: "gateway", Running: false, StartedAt: "2026-12-05T08:00:00Z",
			Image: "sha256:" + strings.Repeat("7c", 32), HostConfig: rvS(rvHostConfig)},
		{ID: rvID('e'), Service: "unlisted-tool", Running: true, StartedAt: "2026-12-06T08:00:00Z",
			Image: "sha256:" + strings.Repeat("8b", 32), HostConfig: rvS(rvHostConfig)},
	}
}

// rvWriteDocker writes the containers into a fresh docker root (or over the
// given one, when root is not empty) and returns it.
func rvWriteDocker(t *testing.T, root string, ctrs []rvCtr) string {
	t.Helper()
	if root == "" {
		root = t.TempDir()
	}
	for _, c := range ctrs {
		dir := filepath.Join(root, "containers", c.ID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		labels := map[string]string{
			"com.docker.compose.project": "deploy", "com.docker.compose.service": c.Service,
			"com.example.note": "/srv/data on 192.0.2.10",
		}
		for k, v := range c.Labels {
			labels[k] = v
		}
		finished := c.FinishedAt
		if finished == "" {
			finished = "0001-01-01T00:00:00Z"
		}
		meta := map[string]any{
			"ID": c.ID, "Name": "/deploy-" + c.Service + "-1", "Image": c.Image,
			"State": map[string]any{"Running": c.Running, "Pid": 4242, "StartedAt": c.StartedAt,
				"FinishedAt": finished},
			"RestartCount": 0,
			"Config": map[string]any{"Hostname": "vm-fixture-7", "Image": "registry.example.invalid/private-image",
				"Env":    []string{"SECRET_KEY=fixture-not-a-real-secret", "DATABASE_URL=sqlite:///data/app.db"},
				"Labels": labels},
			"MountPoints": map[string]any{"/data": map[string]any{"Source": "/var/lib/docker/volumes/x/_data"}},
		}
		data, _ := json.Marshal(meta)
		if err := os.WriteFile(filepath.Join(dir, "config.v2.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		hc := filepath.Join(dir, "hostconfig.json")
		os.Remove(hc)
		if c.HostConfig != nil {
			if err := os.WriteFile(hc, []byte(*c.HostConfig), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root
}

// rvApp returns one app's entry from services.json.
func rvApp(t *testing.T, out, name string) map[string]any {
	t.Helper()
	for _, a := range rvList(rvDoc(t, out, "services.json")["apps"]) {
		if rvStr(rvObj(a)["name"]) == name {
			return rvObj(a)
		}
	}
	t.Fatalf("services.json has no app %q", name)
	return nil
}

// ---- Job results and interventions ---------------------------------------

func rvJobFile(unit string) string { return unit + ".service.json" }
func rvJobUnit(unit string) string { return unit + ".service" }

// rvWriteJob writes one job record in vps-job-result's format.
func rvWriteJob(t *testing.T, dir, unit string, attempt time.Time, result, reason string) {
	t.Helper()
	rec := map[string]any{
		"unit": rvJobUnit(unit), "last_attempt": attempt.Unix(), "finished": attempt.Add(5 * time.Minute).Unix(),
		"result": result, "failure_reason": reason, "last_success": nil,
		"next_run": attempt.Add(24 * time.Hour).Unix(), "person_needed": result != "success",
	}
	if result == "success" {
		rec["last_success"] = attempt.Unix()
	}
	data, _ := json.MarshalIndent(rec, "", " ")
	if err := os.WriteFile(filepath.Join(dir, rvJobFile(unit)), data, 0o640); err != nil {
		t.Fatal(err)
	}
}

// The builder corrects these two to the ledger's real format.
var rvKnownInterventionKind = "deploy-by-hand"

func rvInterventionTime(at time.Time) any { return at.UTC().Format(time.RFC3339) }

func rvInterventionLine(at time.Time, kind, by, detail, bootID string) string {
	data, _ := json.Marshal(map[string]any{"time": rvInterventionTime(at), "kind": kind, "by": by,
		"detail": detail, "boot_id": bootID})
	return string(data)
}

// rvEvents returns the timeline's events, optionally only those of one kind.
func rvEvents(t *testing.T, out, kind string) []map[string]any {
	t.Helper()
	var evs []map[string]any
	for _, e := range rvList(rvDoc(t, out, "timeline.json")["events"]) {
		if kind == "" || rvStr(rvObj(e)["kind"]) == kind {
			evs = append(evs, rvObj(e))
		}
	}
	return evs
}

// rvSource returns the timeline's entry for one source.
func rvSource(t *testing.T, out, name string) map[string]any {
	t.Helper()
	for _, s := range rvList(rvDoc(t, out, "timeline.json")["sources"]) {
		if rvStr(rvObj(s)["name"]) == name {
			return rvObj(s)
		}
	}
	t.Errorf("timeline.json does not list the source %q", name)
	return map[string]any{}
}

func rvTime(t *testing.T, v any) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339, rvStr(v))
	if err != nil {
		t.Errorf("%v is not an RFC 3339 time", v)
	}
	return ts
}

// ---- Records -------------------------------------------------------------

func rvCounts(pass, fail, errs int) map[string]any {
	return map[string]any{"pass": pass, "fail": fail, "error": errs, "not_checked": 0,
		"not_applicable": 0, "accepted_exception": 0}
}

// rvEvidenceRecord is a valid backbar.evidence/1 pass record.
func rvEvidenceRecord(id string) map[string]any {
	return map[string]any{
		"schema": "backbar.evidence/1", "id": id,
		"subject":     "The demo host passed its weekly hardening scan.",
		"source":      map[string]any{"kind": "host", "name": "openscap", "version": "1.3.9"},
		"observed_at": "2026-12-06T10:00:00Z",
		"scope":       map[string]any{"kind": "host", "name": "demo host", "environment": "demo", "traffic": "none"},
		"release":     map[string]any{"component": "scaffold", "version": nil, "commit": "abcdef1"},
		"outcome":     "pass",
		"method":      "The weekly CIS scan ran with the scaffold's tailoring.",
		"counts":      rvCounts(12, 0, 0),
		"freshness":   map[string]any{"limit_seconds": 691200},
		"evidence":    []any{map[string]any{"label": "Scan report", "url": "https://example.org/report"}},
		"topic":       "security", "category": "host-hardening",
	}
}

// rvCostRecord is a valid backbar.cost/1 recorded line.
func rvCostRecord(id string) map[string]any {
	return map[string]any{
		"schema": "backbar.cost/1", "id": id, "period": "2026-11", "line": "vps", "ledger": "ordinary",
		"subject": "The demo server for November.", "status": "recorded", "amount": 4.5, "currency": "USD",
		"basis": "invoice", "observed_at": "2026-12-01T00:00:00Z",
		"source":    map[string]any{"kind": "invoice", "name": "provider invoice"},
		"method":    "Read from the provider's invoice for the month.",
		"evidence":  []any{map[string]any{"label": "Invoice", "withheld": "The invoice names the account holder."}},
		"freshness": map[string]any{"historical": true},
	}
}

func rvWriteRecord(t *testing.T, dir, name string, rec any) string {
	t.Helper()
	var data []byte
	switch r := rec.(type) {
	case []byte:
		data = r
	case string:
		data = []byte(r)
	default:
		data, _ = json.MarshalIndent(r, "", " ")
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// rvIndexIDs returns the ids records/index.json lists.
func rvIndexIDs(t *testing.T, out string) map[string]map[string]any {
	t.Helper()
	ids := map[string]map[string]any{}
	for _, r := range rvList(rvDoc(t, out, "records/index.json")["records"]) {
		ids[rvStr(rvObj(r)["id"])] = rvObj(r)
	}
	return ids
}

// ---- Traffic -------------------------------------------------------------

// The values a Caddy access-log line carries that must never leave the host,
// nor be kept in the collector's state.
var rvTrafficNeedles = []string{
	"patient-884213", "jane.citizen", "tok_LiveQuietVisitor99", "UniqueAgentQuietVisitor",
	"referrer-site", "private-referral-page", "cookieValueQuietVisitor42", "csrfQuietVisitor",
	"setCookieQuietVisitor77", "203.0.113", "2001:db8", "51234", "staff-only-portal", "bearer-xyzzy",
}

// rvCaddyLine is one line of Caddy's JSON access log, with everything a real
// line carries about the visitor.
func rvCaddyLine(ts time.Time, host string, status int, durSec float64) string {
	line := map[string]any{
		"level": "info", "ts": float64(ts.UnixNano()) / 1e9, "logger": "http.log.access.log0", "msg": "handled request",
		"request": map[string]any{
			"remote_ip": "203.0.113.77", "remote_port": "51234", "client_ip": "2001:db8:85a3::8a2e:370:7334",
			"proto": "HTTP/2.0", "method": "GET", "host": host,
			"uri": "/records/patient-884213?email=jane.citizen@example.com&token=tok_LiveQuietVisitor99",
			"headers": map[string]any{
				"User-Agent":      []string{"Mozilla/5.0 (UniqueAgentQuietVisitor/9.9)"},
				"Referer":         []string{"https://referrer-site.example/private-referral-page"},
				"Cookie":          []string{"session=cookieValueQuietVisitor42; csrftoken=csrfQuietVisitor"},
				"X-Forwarded-For": []string{"203.0.113.99, 2001:db8:abcd::99"},
				"Authorization":   []string{"Bearer bearer-xyzzy"},
			},
			"tls": map[string]any{"resumed": false, "version": 772, "server_name": host},
		},
		"bytes_read": 0, "user_id": "jane.citizen@example.com", "duration": durSec, "size": 5120, "status": status,
		"resp_headers": map[string]any{"Set-Cookie": []string{"session=setCookieQuietVisitor77; HttpOnly"},
			"Location": []string{"/records/patient-884213"}},
	}
	data, _ := json.Marshal(line)
	return string(data) + "\n"
}

// rvLines is n lines to one host, one second apart from start.
func rvLines(start time.Time, n int, host string, status int, durSec float64) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		b.WriteString(rvCaddyLine(start.Add(time.Duration(i)*time.Second), host, status, durSec))
	}
	return b.String()
}

// rvTrafficConfig gives each app its public host names and points the
// collector at a fresh access log.
func rvTrafficConfig(t *testing.T) (*config.Config, string) {
	t.Helper()
	cfg := fixtureConfig(t)
	hosts := map[string][]string{
		"monitor":  {"monitor.example.org"},
		"website":  {"example.org", "www.example.org"},
		"gateway":  {"auth.example.org"},
		"bookings": {"bookings.example.org"},
	}
	for i := range cfg.Apps {
		cfg.Apps[i].Hosts = hosts[cfg.Apps[i].Name]
	}
	cfg.Traffic.LowVolumeThreshold = 10
	log := filepath.Join(t.TempDir(), "access.log")
	cfg.Sources.CaddyAccessLog = log
	return cfg, log
}

func rvAppend(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func rvWindow(t *testing.T, tr map[string]any, name string) map[string]any {
	t.Helper()
	for _, w := range rvList(tr["windows"]) {
		if rvStr(rvObj(w)["name"]) == name {
			return rvObj(w)
		}
	}
	t.Fatalf("traffic.json has no %s window", name)
	return nil
}

// rvRows maps each listed app's row by name.
func rvRows(w map[string]any) map[string]map[string]any {
	rows := map[string]map[string]any{}
	for _, a := range rvList(w["apps"]) {
		rows[rvStr(rvObj(a)["name"])] = rvObj(a)
	}
	return rows
}

// rvRequests is a row's request count, or -1 when it is not published.
func rvRequests(row map[string]any) float64 {
	v, st := rvMetric(row["requests"])
	if v == nil || st != snapshot.Measured {
		return -1
	}
	return *v
}

// rvSeries maps a series' unix times to its values (nil for null).
func rvSeries(w map[string]any, key string) map[int64]*float64 {
	pts := map[int64]*float64{}
	for _, p := range rvList(rvObj(w["series"])[key]) {
		pair := rvList(p)
		if len(pair) != 2 {
			continue
		}
		ts, _ := rvNum(pair[0])
		if v, ok := rvNum(pair[1]); ok {
			pts[int64(ts)] = &v
		} else {
			pts[int64(ts)] = nil
		}
	}
	return pts
}

// rvNoMeasuredMetric fails when any Metric in the document is measured.
func rvNoMeasuredMetric(t *testing.T, what string, v any) {
	t.Helper()
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["unit"]; ok {
			if st, _ := x["status"].(string); st == snapshot.Measured {
				t.Errorf("%s: a metric reads measured although nothing was read: %v", what, x)
			}
		}
		for _, c := range x {
			rvNoMeasuredMetric(t, what, c)
		}
	case []any:
		for _, c := range x {
			rvNoMeasuredMetric(t, what, c)
		}
	}
}
