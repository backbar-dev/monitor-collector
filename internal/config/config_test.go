package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const good = `{"schema":"backbar.monitor.collector-config/1","out_dir":"/o","state_dir":"/s","target_class":"live demo host","sample_interval_seconds":30,
"apps":[{"name":"monitor","title":"Monitor","services":["monitor"]}],"sources":{}}`

func load(t *testing.T, s string) error {
	p := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(p, []byte(s), 0o600)
	_, err := Load(p)
	return err
}

func TestConfig(t *testing.T) {
	if err := load(t, good); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"unknown field": strings.Replace(good, `"sources":{}`, `"sources":{},"extra":1`, 1),
		"schema":        strings.Replace(good, "collector-config/1", "collector-config/2", 1),
		"target class":  strings.Replace(good, "live demo host", "production", 1),
		"interval":      strings.Replace(good, `"sample_interval_seconds":30`, `"sample_interval_seconds":1`, 1),
		"app name":      strings.Replace(good, `"name":"monitor"`, `"name":"Mon itor"`, 1),
		"app title":     strings.Replace(good, `"title":"Monitor"`, `"title":"<script>"`, 1),
	}
	for name, s := range bad {
		if err := load(t, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAppRoles(t *testing.T) {
	configuration := func(project, apps string) string {
		return `{"schema":"backbar.monitor.collector-config/1","out_dir":"/o","state_dir":"/s","target_class":"live demo host","sample_interval_seconds":30,` +
			project + `"apps":[` + apps + `],"sources":{}}`
	}
	const project = `"compose_project":"deploy",`
	const application = `{"name":"club","title":"Club","services":["club"],"role":"application"}`
	const infrastructure = `{"name":"edge","title":"Edge","services":["edge"],"role":"infrastructure"}`
	const observability = `{"name":"monitor","title":"Monitor","services":["monitor"],"role":"observability"}`
	const legacy = `{"name":"club","title":"Club","services":["proxy"]},{"name":"edge","title":"Edge","services":["proxy"]}`
	mixed := application + "," + infrastructure + "," + observability

	for _, test := range []struct {
		name, project, apps, wantError string
	}{
		{"legacy without project and shared service", "", legacy, ""},
		{"legacy padded compose project", `"compose_project":" deploy ",`, legacy, ""},
		{"legacy empty allowlist", "", "", ""},
		{"all explicit roles", project, mixed, ""},
		{"explicit without applications", project, infrastructure + "," + observability, ""},
		{"partially classified", project, application + `,{"name":"edge","title":"Edge"}`, "role is required on every app"},
		{"unknown role", project, strings.Replace(application, "application", "app", 1), "role must be application"},
		{"wrong case", project, strings.Replace(application, "application", "Application", 1), "role must be application"},
		{"empty role", project, strings.Replace(application, `"application"`, `""`, 1), "role must be application"},
		{"null role", project, strings.Replace(application, `"application"`, "null", 1), "role must be application"},
		{"numeric role", project, strings.Replace(application, `"application"`, "3", 1), "role must be application"},
		{"unknown app field", project, strings.Replace(application, `"role"`, `"rol"`, 1), "unknown field"},
		{"missing compose project", "", mixed, "compose_project is required"},
		{"blank compose project", `"compose_project":" ",`, mixed, "compose_project is required"},
		{"leading compose project whitespace", `"compose_project":" deploy",`, mixed, "compose_project must not have surrounding whitespace"},
		{"trailing compose project whitespace", `"compose_project":"deploy\t",`, mixed, "compose_project must not have surrounding whitespace"},
		{"service in multiple groups", project,
			application + "," + strings.Replace(infrastructure, `["edge"]`, `["club"]`, 1), `service "club" belongs to both`},
		{"service repeated in same group", project, strings.Replace(application, `["club"]`, `["club","club"]`, 1), ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := load(t, configuration(test.project, test.apps))
			if test.wantError == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("got %v, want error including %q", err, test.wantError)
			}
		})
	}
}
