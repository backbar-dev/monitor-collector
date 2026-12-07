package collect

// Reviewer tests for CRM-007 (design/crm007.md): each app's signed-identity
// mode, read from the newest entry of its main container's healthcheck log
// (State.Health.Log in config.v2.json), where the app prints exactly one
// line "gateway-assertion=<off|warn|enforce>". Only the mode and the newest
// entry's End time are published; anything else is null, and a missing or
// doubtful report is never shown as a mode.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rvHealth is one State.Health.Log entry as Docker writes it.
type rvHealth struct {
	End    string
	Output string
	Exit   int
}

// rvSetHealth adds State.Health to a container's config.v2.json in the
// docker root, entries oldest first (Docker keeps the newest last). A nil
// log leaves State.Health out; an empty one writes "Log": [].
func rvSetHealth(t *testing.T, root, id string, log []rvHealth) {
	t.Helper()
	p := filepath.Join(root, "containers", id, "config.v2.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var meta map[string]any
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	if log != nil {
		entries := []any{}
		for _, e := range log {
			start := e.End
			if ts, err := time.Parse(time.RFC3339Nano, e.End); err == nil {
				start = ts.Add(-150 * time.Millisecond).Format(time.RFC3339Nano)
			}
			entries = append(entries, map[string]any{"Start": start, "End": e.End, "ExitCode": e.Exit, "Output": e.Output})
		}
		status := "healthy"
		if len(log) > 0 && log[len(log)-1].Exit != 0 {
			status = "unhealthy"
		}
		meta["State"].(map[string]any)["Health"] = map[string]any{"Status": status, "FailingStreak": 0, "Log": entries}
	}
	data, _ = json.Marshal(meta)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Text a healthcheck may print besides the contract line, none of which
// may be published.
const rvHealthNoise = "GET /healthz 200 from 203.0.113.9 key_id=kid-7f3a9c secret token=tok_HealthNoise42 at /var/lib/app/data.db\n" +
	"signing key kid-7f3a9c loaded; gateway jwks https://auth.example.org/.well-known/jwks.json\n"

var rvHealthNeedles = []string{"kid-7f3a9c", "tok_HealthNoise42", "203.0.113", "healthz", "jwks", "data.db", "signing key"}

// rvIdentity returns the app's identity_check (nil when null or absent)
// and whether the key is present at all.
func rvIdentity(t *testing.T, out, app string) (map[string]any, bool) {
	t.Helper()
	a := rvApp(t, out, app)
	v, ok := a["identity_check"]
	return rvObj(v), ok
}

// rvCheckIdentityShape holds for every app in services.json: identity_check
// is null, or carries exactly a known mode and an RFC 3339 UTC time no later
// than the run, and nothing else.
func rvCheckIdentityShape(t *testing.T, out string, now time.Time) {
	t.Helper()
	for _, av := range rvList(rvDoc(t, out, "services.json")["apps"]) {
		a := rvObj(av)
		ic := rvObj(a["identity_check"])
		if a["identity_check"] != nil && ic == nil {
			t.Errorf("%v: identity_check is not an object or null: %v", a["name"], a["identity_check"])
			continue
		}
		if ic == nil {
			continue
		}
		switch ic["mode"] {
		case "off", "warn", "enforce":
		default:
			t.Errorf("%v: identity_check.mode = %v", a["name"], ic["mode"])
		}
		at, err := time.Parse(time.RFC3339, rvStr(ic["reported_at"]))
		if err != nil || !strings.HasSuffix(rvStr(ic["reported_at"]), "Z") || strings.Contains(rvStr(ic["reported_at"]), ".") {
			t.Errorf("%v: reported_at = %v, want RFC 3339 UTC to the second", a["name"], ic["reported_at"])
		} else if at.After(now.Add(5 * time.Minute)) {
			t.Errorf("%v: reported_at %v is after the run", a["name"], ic["reported_at"])
		}
		for k := range ic {
			if k != "mode" && k != "reported_at" {
				t.Errorf("%v: identity_check publishes %s", a["name"], k)
			}
		}
	}
}

func rvIdentityRun(t *testing.T, mod func(c *rvCtr), log []rvHealth) (string, map[string]any, bool) {
	t.Helper()
	cfg := fixtureConfig(t)
	root := rvWriteDocker(t, "", rvWithMonitor(func(c *rvCtr) {
		if mod != nil {
			mod(c)
		}
	}))
	rvSetHealth(t, root, rvID('a'), log)
	cfg.Sources.DockerRoot = root
	out := rvRun(t, cfg, fixedNow)
	rvCheckIdentityShape(t, out, fixedNow)
	rvNoNeedles(t, out, "published", rvHealthNeedles)
	ic, present := rvIdentity(t, out, "monitor")
	return out, ic, present
}

var (
	rvEnd1 = fixedNow.Add(-90 * time.Second).Format(time.RFC3339Nano) // older
	rvEnd2 = "2026-12-06T11:59:30.734512345Z"                         // newest
)

func TestReviewerIdentityReported(t *testing.T) {
	cases := map[string]struct {
		log  []rvHealth
		mode string
	}{
		"the line alone":              {[]rvHealth{{rvEnd2, "gateway-assertion=enforce\n", 0}}, "enforce"},
		"without a final newline":     {[]rvHealth{{rvEnd2, "gateway-assertion=warn", 0}}, "warn"},
		"among other lines":           {[]rvHealth{{rvEnd2, rvHealthNoise + "gateway-assertion=off\n" + rvHealthNoise, 0}}, "off"},
		"the newest entry wins":       {[]rvHealth{{rvEnd1, "gateway-assertion=enforce\n", 0}, {rvEnd2, "gateway-assertion=warn\n", 0}}, "warn"},
		"after older entries without": {[]rvHealth{{rvEnd1, "ok\n", 0}, {rvEnd2, "gateway-assertion=enforce\n", 0}}, "enforce"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, ic, _ := rvIdentityRun(t, nil, c.log)
			if ic == nil || ic["mode"] != c.mode {
				t.Fatalf("identity_check = %v, want mode %s", ic, c.mode)
			}
			if ic["reported_at"] != "2026-12-06T11:59:30Z" {
				t.Errorf("reported_at = %v, want the newest entry's End in UTC to the second", ic["reported_at"])
			}
		})
	}
}

// Every shape the contract does not allow gives null: never a mode, never
// an empty object, never "off" standing in for "not reported".
func TestReviewerIdentityNullShapes(t *testing.T) {
	future := fixedNow.Add(time.Hour).Format(time.RFC3339Nano)
	big := strings.Repeat("p", 4<<10) + "\ngateway-assertion=enforce\n"
	cases := map[string]struct {
		mod func(c *rvCtr)
		log []rvHealth
	}{
		"a prefix":                {nil, []rvHealth{{rvEnd2, "xgateway-assertion=enforce\n", 0}}},
		"extra text after":        {nil, []rvHealth{{rvEnd2, "gateway-assertion=enforce extra\n", 0}}},
		"a trailing space":        {nil, []rvHealth{{rvEnd2, "gateway-assertion=enforce \n", 0}}},
		"a leading space":         {nil, []rvHealth{{rvEnd2, " gateway-assertion=enforce\n", 0}}},
		"the line inside another": {nil, []rvHealth{{rvEnd2, "note: gateway-assertion=enforce\n", 0}}},
		"upper-case value":        {nil, []rvHealth{{rvEnd2, "gateway-assertion=ENFORCE\n", 0}}},
		"upper-case key":          {nil, []rvHealth{{rvEnd2, "GATEWAY-ASSERTION=enforce\n", 0}}},
		"an unknown value":        {nil, []rvHealth{{rvEnd2, "gateway-assertion=strict\n", 0}}},
		"an empty value":          {nil, []rvHealth{{rvEnd2, "gateway-assertion=\n", 0}}},
		"spaces round the sign":   {nil, []rvHealth{{rvEnd2, "gateway-assertion = enforce\n", 0}}},
		"two different lines":     {nil, []rvHealth{{rvEnd2, "gateway-assertion=enforce\ngateway-assertion=off\n", 0}}},
		"the same line twice":     {nil, []rvHealth{{rvEnd2, "gateway-assertion=enforce\ngateway-assertion=enforce\n", 0}}},
		"a NUL in the line":       {nil, []rvHealth{{rvEnd2, "gateway-assertion=enforce\x00\n", 0}}},
		// An older entry never stands in for a newer one without the line.
		"the newest has no line": {nil, []rvHealth{{rvEnd1, "gateway-assertion=enforce\n", 0}, {rvEnd2, "ok\n", 0}}},
		"the newest is empty":    {nil, []rvHealth{{rvEnd1, "gateway-assertion=enforce\n", 0}, {rvEnd2, "", 1}}},
		"output over 4 KiB":      {nil, []rvHealth{{rvEnd2, big, 0}}},
		"End in the future":      {nil, []rvHealth{{future, "gateway-assertion=enforce\n", 0}}},
		"End malformed":          {nil, []rvHealth{{"yesterday", "gateway-assertion=enforce\n", 0}}},
		"End the zero time":      {nil, []rvHealth{{"0001-01-01T00:00:00Z", "gateway-assertion=enforce\n", 0}}},
		"an empty health log":    {nil, []rvHealth{}},
		"no health log":          {nil, nil},
		"a stopped container": {func(c *rvCtr) { c.Running, c.FinishedAt = false, "2026-12-06T11:59:45Z" },
			[]rvHealth{{rvEnd2, "gateway-assertion=enforce\n", 0}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, ic, _ := rvIdentityRun(t, c.mod, c.log)
			if ic != nil {
				t.Errorf("identity_check = %v, want null", ic)
			}
			if raw := rvApp(t, out, "monitor")["identity_check"]; raw != nil {
				t.Errorf("identity_check is %v, not null", raw)
			}
			// Nothing of a refused report reaches services.json (matched with
			// case, since benchmark titles elsewhere say "enforce").
			data, _ := os.ReadFile(filepath.Join(out, "services.json"))
			for _, n := range []string{"gateway-assertion", "xgateway", "extra", "strict", "ENFORCE", "GATEWAY", "pppppppp"} {
				if strings.Contains(string(data), n) {
					t.Errorf("services.json holds %q", n)
				}
			}
		})
	}
}

// Missing is never a pass: apps with no report, and an app whose identity
// would only come from another service's container, read null.
func TestReviewerIdentityMissingIsNeverAPass(t *testing.T) {
	cfg := fixtureConfig(t)
	root := rvWriteDocker(t, "", rvBaseCtrs())
	// caddy is website's fallback container, not its main one; gateway is
	// stopped; bookings has no container.
	rvSetHealth(t, root, rvID('b'), []rvHealth{{rvEnd2, "gateway-assertion=enforce\n", 0}})
	rvSetHealth(t, root, rvID('d'), []rvHealth{{rvEnd2, "gateway-assertion=enforce\n", 0}})
	cfg.Sources.DockerRoot = root
	out := rvRun(t, cfg, fixedNow)
	rvCheckIdentityShape(t, out, fixedNow)
	for _, app := range []string{"monitor", "website", "gateway", "bookings"} {
		if ic, _ := rvIdentity(t, out, app); ic != nil {
			t.Errorf("%s: identity_check = %v, want null", app, ic)
		}
	}
	// The whole snapshot holds no mode at all.
	data, _ := os.ReadFile(filepath.Join(out, "services.json"))
	for _, m := range []string{`"enforce"`, `"warn"`, `"mode"`} {
		if strings.Contains(string(data), m) {
			t.Errorf("services.json holds %s with no app reporting", m)
		}
	}
	// And with the container metadata unreadable, nothing either.
	cfg.Sources.DockerRoot = filepath.Join(t.TempDir(), "absent")
	out = rvRun(t, cfg, fixedNow.Add(30*time.Second))
	for _, app := range []string{"monitor", "website", "gateway", "bookings"} {
		if ic, _ := rvIdentity(t, out, app); ic != nil {
			t.Errorf("%s without container metadata: identity_check = %v", app, ic)
		}
	}
}

// A report is not carried from one run to the next: when the newest entry
// stops carrying the line, the next snapshot reads null.
func TestReviewerIdentityNotCarriedOver(t *testing.T) {
	cfg := fixtureConfig(t)
	root := rvWriteDocker(t, "", rvBaseCtrs())
	rvSetHealth(t, root, rvID('a'), []rvHealth{{rvEnd1, "gateway-assertion=enforce\n", 0}})
	cfg.Sources.DockerRoot = root
	out := rvRun(t, cfg, fixedNow)
	if ic, _ := rvIdentity(t, out, "monitor"); ic == nil || ic["mode"] != "enforce" {
		t.Fatalf("first run: %v", ic)
	}
	rvWriteDocker(t, root, rvBaseCtrs())
	rvSetHealth(t, root, rvID('a'), []rvHealth{{rvEnd1, "gateway-assertion=enforce\n", 0}, {rvEnd2, "ok\n", 0}})
	out = rvRun(t, cfg, fixedNow.Add(30*time.Second))
	if ic, _ := rvIdentity(t, out, "monitor"); ic != nil {
		t.Errorf("an earlier report is carried over: %v", ic)
	}
}

// Nothing of the health log is kept in the private state either.
func TestReviewerIdentityStateKeepsNoOutput(t *testing.T) {
	cfg := fixtureConfig(t)
	root := rvWriteDocker(t, "", rvBaseCtrs())
	rvSetHealth(t, root, rvID('a'), []rvHealth{{rvEnd2, rvHealthNoise + "gateway-assertion=warn\n", 0}})
	cfg.Sources.DockerRoot = root
	rvRun(t, cfg, fixedNow)
	rvNoNeedles(t, cfg.StateDir, "state", rvHealthNeedles)
}

// A report older than IdentityFreshFor (15 minutes, the builder's choice on
// the open point) no longer describes the running app: the healthcheck may
// have stopped while the container runs on.
func TestReviewerIdentityStaleReportIsNull(t *testing.T) {
	for name, c := range map[string]struct {
		age  time.Duration
		want bool
	}{"14 minutes old": {14 * time.Minute, true}, "16 minutes old": {16 * time.Minute, false}, "a day old": {24 * time.Hour, false}} {
		t.Run(name, func(t *testing.T) {
			end := fixedNow.Add(-c.age).Format(time.RFC3339Nano)
			_, ic, _ := rvIdentityRun(t, nil, []rvHealth{{end, "gateway-assertion=enforce\n", 0}})
			if (ic != nil) != c.want {
				t.Errorf("a report %s: identity_check = %v", name, ic)
			}
		})
	}
}
