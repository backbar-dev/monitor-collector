package collect

// Reviewer tests for C15 in services.json: each app's version, limits,
// declaration and start time. The declaration fixtures use the label exactly
// as vps-app-kit's declaration package writes it (members, public and
// webhooks as lists of {path, reason}, smtp as a host string,
// hard_unconfirmed, card_pages, card_roles, network), because that is what a
// real image carries.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

const rvDeclLabel = "org.vps-app-kit.declaration"

func rvDecl(mod func(d map[string]any)) string {
	d := map[string]any{
		"card_pages": []any{"/card/ward-seven-handover"}, "card_roles": []any{"night-registrar-card"},
		"data_class": "personal", "hard_unconfirmed": []any{},
		"members": []any{"cardiology-consultants-private"}, "name": "monitor",
		"network":  []any{"/kiosk/theatre-board"},
		"outbound": []any{"api.example.org", "mail-relay.example.net"},
		"public":   []any{map[string]any{"path": "/patients-export-public", "reason": "Export for Dr Quillfeather"}},
		"roles":    []any{"ward-clerk-role", "theatre-lead-role"}, "schema": 1,
		"smtp":     "smtp.private-relay.example.net",
		"webhooks": []any{map[string]any{"path": "/hooks/pager-hidden-path", "reason": "Pager vendor Zephyrcorp"}},
	}
	if mod != nil {
		mod(d)
	}
	data, _ := json.Marshal(d)
	return string(data)
}

// Everything in rvDecl that may only ever be published as a count, or not
// at all.
var rvDeclNeedles = []string{
	"ward-seven-handover", "night-registrar-card", "cardiology-consultants-private", "theatre-board",
	"patients-export-public", "Quillfeather", "ward-clerk-role", "theatre-lead-role", "private-relay",
	"pager-hidden-path", "Zephyrcorp", "Okonkwo",
}

func rvWithMonitor(mod func(c *rvCtr)) []rvCtr {
	ctrs := rvBaseCtrs()
	mod(&ctrs[0])
	return ctrs
}

// A refused or absent declaration publishes its status and reason only:
// never a default data class, an empty outbound list, smtp false or zero
// counts standing in for a declaration that was not read.
func rvCheckNoDeclFields(t *testing.T, decl map[string]any) {
	t.Helper()
	for _, k := range []string{"schema", "data_class", "outbound", "smtp", "roles", "member_groups", "public_paths", "webhooks"} {
		if v, ok := decl[k]; ok && v != nil {
			t.Errorf("declaration %q publishes %s = %v", decl["status"], k, v)
		}
	}
	if strings.TrimSpace(rvStr(decl["reason"])) == "" {
		t.Errorf("declaration %q has no reason", decl["status"])
	}
}

func TestReviewerDeclarationPublishesCountsOnly(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(c *rvCtr) { c.Labels[rvDeclLabel] = rvDecl(nil) }))
	out := rvRun(t, cfg, fixedNow)
	decl := rvObj(rvApp(t, out, "monitor")["declaration"])
	if decl["status"] != "declared" || decl["data_class"] != "personal" || decl["smtp"] != true {
		t.Fatalf("a valid declaration: %v", decl)
	}
	if n, _ := rvNum(decl["schema"]); n != 1 {
		t.Errorf("schema = %v", decl["schema"])
	}
	ob := rvList(decl["outbound"])
	if len(ob) != 2 || ob[0] != "api.example.org" || ob[1] != "mail-relay.example.net" {
		t.Errorf("outbound = %v", decl["outbound"])
	}
	// roles may or may not include card roles, and public_paths may or may
	// not include network paths; the design does not say (see the notes).
	if n, _ := rvNum(decl["roles"]); n != 2 && n != 3 {
		t.Errorf("roles = %v", decl["roles"])
	}
	if n, _ := rvNum(decl["member_groups"]); n != 1 {
		t.Errorf("member_groups = %v", decl["member_groups"])
	}
	if n, _ := rvNum(decl["public_paths"]); n != 1 && n != 2 {
		t.Errorf("public_paths = %v", decl["public_paths"])
	}
	if n, _ := rvNum(decl["webhooks"]); n != 1 {
		t.Errorf("webhooks = %v", decl["webhooks"])
	}
	rvNoNeedles(t, out, "published", rvDeclNeedles)
	// An app without the label is "not declared", with nothing else.
	web := rvObj(rvApp(t, out, "website")["declaration"])
	if web["status"] != "not declared" {
		t.Errorf("website without a label: %v", web)
	}
	rvCheckNoDeclFields(t, web)
}

func TestReviewerDeclarationRefusals(t *testing.T) {
	many := []any{}
	for i := 0; i < 21; i++ {
		many = append(many, "host"+itoa(i)+".example.org")
	}
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + ".org"
	set := func(k string, v any) string { return rvDecl(func(d map[string]any) { d[k] = v }) }
	cases := map[string]string{
		"over 64 KiB":           rvDecl(func(d map[string]any) { d["roles"] = []any{strings.Repeat("r", 65<<10)} }),
		"not JSON":              `{"schema":1,"name":"monitor","data_class":"none"`,
		"binary":                "\x00\x01\xff\xfe{\"schema\":1}",
		"another app's name":    set("name", "bookings"),
		"unknown data class":    set("data_class", "secret"),
		"schema 2":              set("schema", 2),
		"schema as a string":    set("schema", "1"),
		"IPv4 literal":          set("outbound", []any{"api.example.org", "203.0.113.5"}),
		"IPv6 literal":          set("outbound", []any{"2001:db8::1"}),
		"bracketed IPv6":        set("outbound", []any{"[2001:db8::1]"}),
		"a path":                set("outbound", []any{"api.example.org/v1/patients-feed"}),
		"a URL":                 set("outbound", []any{"https://api.example.org"}),
		"a port":                set("outbound", []any{"api.example.org:8443"}),
		"upper case":            set("outbound", []any{"API.Example.org"}),
		"one label":             set("outbound", []any{"exfil-single-label"}),
		"numeric last label":    set("outbound", []any{"exfil.10"}),
		"an email":              set("outbound", []any{"jane.citizen@example.com"}),
		"21 hosts":              set("outbound", many),
		"a host over 253 chars": set("outbound", []any{long}),
		"outbound not a list":   set("outbound", "api.example.org"),
		"smtp not a string":     set("smtp", map[string]any{"host": "smtp.private-relay.example.net"}),
		"outbound with a space": set("outbound", []any{"api.example.org evil-exfil.example.org"}),
		"outbound with a NUL":   set("outbound", []any{"api.example.org\x00.evil"}),
	}
	for name, label := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(c *rvCtr) { c.Labels[rvDeclLabel] = label }))
			out := rvRun(t, cfg, fixedNow)
			decl := rvObj(rvApp(t, out, "monitor")["declaration"])
			if decl["status"] != "refused" {
				t.Errorf("status = %v, want refused", decl["status"])
			}
			rvCheckNoDeclFields(t, decl)
			// The fixed reason never echoes the offending input.
			rvNoNeedles(t, out, "published", append([]string{"exfil", "patients-feed", "203.0.113", "host20.example",
				"bbbbbbbbbbbbbbbbbbbb"}, rvDeclNeedles...))
		})
	}
}

// A declaration still waiting on a hard-to-undo decision carries free text
// ("file: decision"); whatever its status, that text is never published.
func TestReviewerDeclarationNeverPublishesHardUnconfirmed(t *testing.T) {
	cfg := fixtureConfig(t)
	label := rvDecl(func(d map[string]any) {
		d["hard_unconfirmed"] = []any{"internal/store.go: keep Harriet Okonkwo's records indefinitely"}
	})
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(c *rvCtr) { c.Labels[rvDeclLabel] = label }))
	out := rvRun(t, cfg, fixedNow)
	rvNoNeedles(t, out, "published", []string{"Okonkwo", "store.go", "indefinitely"})
}

func TestReviewerVersionWithheldByDefault(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvBaseCtrs())
	out := rvRun(t, cfg, fixedNow)
	for _, app := range []string{"monitor", "website"} {
		v := rvObj(rvApp(t, out, app)["version"])
		if v["status"] != "withheld" || v["revision"] != nil || v["image"] != nil {
			t.Errorf("%s version without the operator's choice: %v", app, v)
		}
	}
	rvNoNeedles(t, out, "published", []string{rvRevMonitor[:12], rvRevCaddy[:12], rvImgMonitor[7:19], rvImgCaddy[7:19],
		rvRevMonitor[:7], rvRevCaddy[:7]})
}

func TestReviewerVersionPublishedWhenChosen(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Publish.ReleaseIDs = true
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvBaseCtrs())
	out := rvRun(t, cfg, fixedNow)
	v := rvObj(rvApp(t, out, "monitor")["version"])
	if v["status"] != "published" || v["revision"] != rvRevMonitor[:12] || v["image"] != "sha256:"+rvImgMonitor[7:19] {
		t.Errorf("monitor version: %v", v)
	}
	// website has no "website" service, so its primary container is its
	// first configured service with a container: caddy.
	w := rvObj(rvApp(t, out, "website")["version"])
	if w["revision"] != rvRevCaddy[:12] {
		t.Errorf("website version should be caddy's: %v", w)
	}
	// Never the full revision or digest.
	rvNoNeedles(t, out, "published", []string{rvRevMonitor[:13], rvImgMonitor[7:20]})
}

func TestReviewerVersionMalformedIsUnknown(t *testing.T) {
	cases := map[string][2]string{ // revision label, Image
		"upper-case revision":    {"0123456789ABCDEF", "sha256:xyz"},
		"short revision":         {"abc12", ""},
		"revision of 41 hex":     {strings.Repeat("a", 41), "sha256:" + strings.Repeat("a", 63)},
		"revision with a suffix": {"0123456; rm -rf", "sha256:" + strings.Repeat("a", 65)},
		"image without sha256":   {"", strings.Repeat("ab", 32)},
		"no label, no image":     {"", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Publish.ReleaseIDs = true
			cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(ctr *rvCtr) {
				delete(ctr.Labels, "org.opencontainers.image.revision")
				if c[0] != "" {
					ctr.Labels["org.opencontainers.image.revision"] = c[0]
				}
				ctr.Image = c[1]
			}))
			out := rvRun(t, cfg, fixedNow)
			v := rvObj(rvApp(t, out, "monitor")["version"])
			if v["status"] != "unknown" || v["revision"] != nil || v["image"] != nil {
				t.Errorf("version from malformed input: %v", v)
			}
			rvNoNeedles(t, out, "published", []string{"rm -rf", "0123456789AB"})
		})
	}
}

func TestReviewerLimitsFromHostConfig(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvBaseCtrs())
	out := rvRun(t, cfg, fixedNow)
	lim := rvObj(rvApp(t, out, "monitor")["limits"])
	if v, st := rvMetric(lim["memory_mib"]); st != snapshot.Measured || v == nil || *v != 256 {
		t.Errorf("memory_mib = %v", lim["memory_mib"])
	}
	if v, st := rvMetric(lim["pids"]); st != snapshot.Measured || v == nil || *v != 128 {
		t.Errorf("pids = %v", lim["pids"])
	}
	for _, k := range []string{"read_only_root", "no_new_privileges", "all_capabilities_dropped"} {
		if lim[k] != true {
			t.Errorf("%s = %v", k, lim[k])
		}
	}
	// Nothing else in hostconfig.json is read.
	rvNoNeedles(t, out, "published", []string{"secret-mount-alpha", "db-internal-alpha", "size=16m", "json-file", "deploy_monitor_proxy"})
}

func TestReviewerLimitsGapsAreNeverZero(t *testing.T) {
	big := `{"Memory":268435456,"PidsLimit":128,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"CapDrop":["ALL"],"Binds":["` +
		strings.Repeat("x", 300<<10) + `"]}`
	type want struct {
		memory, pids     string // the metric status wanted
		ro, nnp, capdrop any    // true, false or nil
	}
	unavailable := want{snapshot.Unavailable, snapshot.Unavailable, nil, nil, nil}
	cases := map[string]struct {
		hc   *string
		want want
	}{
		"Memory 0 means no limit": {rvS(`{"Memory":0,"PidsLimit":0,"ReadonlyRootfs":false,"SecurityOpt":null,"CapDrop":null}`),
			want{"not set", "not set", false, false, false}},
		"PidsLimit -1": {rvS(`{"Memory":0,"PidsLimit":-1,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges"],"CapDrop":["ALL"]}`),
			want{"not set", "not set", true, true, true}},
		"PidsLimit absent": {rvS(`{"Memory":1048576,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"CapDrop":["ALL"]}`),
			want{snapshot.Measured, "not set", true, true, true}},
		"no-new-privileges:false is not set": {rvS(`{"Memory":1048576,"PidsLimit":5,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:false","label=disable"],"CapDrop":["NET_RAW"]}`),
			want{snapshot.Measured, snapshot.Measured, true, false, false}},
		"no hostconfig.json": {nil, unavailable},
		"over 256 KiB":       {rvS(big), unavailable},
		"not JSON":           {rvS(`{"Memory":268435456,`), unavailable},
		"binary":             {rvS("\x00\xff\xfe\x01"), unavailable},
		"Memory as a string": {rvS(`{"Memory":"268435456","PidsLimit":128}`), unavailable},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(ctr *rvCtr) { ctr.HostConfig = c.hc }))
			out := rvRun(t, cfg, fixedNow)
			lim := rvObj(rvApp(t, out, "monitor")["limits"])
			for k, st := range map[string]string{"memory_mib": c.want.memory, "pids": c.want.pids} {
				v, got := rvMetric(lim[k])
				if got != st {
					t.Errorf("%s status = %q, want %q (%v)", k, got, st, lim[k])
				}
				if st != snapshot.Measured && v != nil {
					t.Errorf("%s carries %v with status %q", k, *v, got)
				}
			}
			for k, w := range map[string]any{"read_only_root": c.want.ro, "no_new_privileges": c.want.nnp,
				"all_capabilities_dropped": c.want.capdrop} {
				if lim[k] != w {
					t.Errorf("%s = %v, want %v", k, lim[k], w)
				}
			}
		})
	}
}

func TestReviewerStartedAt(t *testing.T) {
	cases := map[string]struct {
		running bool
		started string
		want    any
	}{
		"running":                   {true, "2026-12-06T09:00:00.123456789Z", "2026-12-06T09:00:00Z"},
		"never started (zero time)": {true, "0001-01-01T00:00:00Z", nil},
		// A stopped container is not "running since" its last start.
		"stopped": {false, "2026-12-05T08:00:00Z", nil},
		// A start in the future is not a start.
		"in the future": {true, "2026-12-06T13:00:00Z", nil},
		"malformed":     {true, "yesterday at 192.0.2.7", nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(ctr *rvCtr) {
				ctr.Running, ctr.StartedAt = c.running, c.started
			}))
			out := rvRun(t, cfg, fixedNow)
			got := rvApp(t, out, "monitor")["started_at"]
			if c.want == nil {
				if got != nil {
					t.Errorf("started_at = %v, want null", got)
				}
				return
			}
			if ts := rvTime(t, got); !ts.Equal(rvTime(t, c.want)) {
				t.Errorf("started_at = %v, want %v", got, c.want)
			}
		})
	}
}

// An unreadable container root still lists every app, and the new fields
// read as gaps, never as "not declared", "unknown" limits of zero or a
// version from an earlier run.
func TestReviewerServicesWithoutDockerRoot(t *testing.T) {
	cfg := fixtureConfig(t)
	cfg.Publish.ReleaseIDs = true
	cfg.Sources.DockerRoot = rvWriteDocker(t, "", rvWithMonitor(func(c *rvCtr) { c.Labels[rvDeclLabel] = rvDecl(nil) }))
	rvRun(t, cfg, fixedNow)
	cfg.Sources.DockerRoot = t.TempDir() + "/absent"
	out := rvRun(t, cfg, fixedNow.Add(30*time.Second))
	a := rvApp(t, out, "monitor")
	if rvObj(a["declaration"])["status"] == "declared" {
		t.Errorf("a declaration from the previous run is shown as current: %v", a["declaration"])
	}
	if v := rvObj(a["version"]); v["revision"] != nil {
		t.Errorf("a revision from the previous run is shown as current: %v", v)
	}
	lim := rvObj(a["limits"])
	for _, k := range []string{"memory_mib", "pids"} {
		if v, st := rvMetric(lim[k]); v != nil || st == snapshot.Measured || st == "not set" {
			t.Errorf("%s without container metadata: %v", k, lim[k])
		}
	}
	for _, k := range []string{"read_only_root", "no_new_privileges", "all_capabilities_dropped"} {
		if lim[k] != nil {
			t.Errorf("%s without container metadata = %v", k, lim[k])
		}
	}
	if a["started_at"] != nil {
		t.Errorf("started_at without container metadata = %v", a["started_at"])
	}
}
