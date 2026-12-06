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
