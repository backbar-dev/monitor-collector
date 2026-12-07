package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func identityRun(t *testing.T, running bool, end, output string) map[string]any {
	t.Helper()
	cfg := fixtureConfig(t)
	root := t.TempDir()
	cfg.Sources.DockerRoot = root
	d := filepath.Join(root, "containers", strings.Repeat("7", 64))
	os.MkdirAll(d, 0o755)
	state := map[string]any{"Running": running, "StartedAt": "2026-12-06T09:00:00Z"}
	if output != "" || end != "" {
		state["Health"] = map[string]any{"Log": []any{
			map[string]any{"End": "2026-12-06T11:00:00Z", "Output": "gateway-assertion=enforce\n"},
			map[string]any{"End": end, "Output": output},
		}}
	}
	b, _ := json.Marshal(map[string]any{"State": state, "Config": map[string]any{"Labels": map[string]string{
		"com.docker.compose.project": "deploy", "com.docker.compose.service": "monitor"}}})
	os.WriteFile(filepath.Join(d, "config.v2.json"), b, 0o644)
	return appOf(t, run(t, cfg, fixedNow), "monitor")
}

func TestIdentityCheckFromTheNewestHealthcheck(t *testing.T) {
	end := "2026-12-06T11:59:30.123Z"
	a := identityRun(t, true, end, "ok\ngateway-assertion=warn\n")
	ic, _ := a["identity_check"].(map[string]any)
	if ic == nil || ic["mode"] != "warn" || ic["reported_at"] != "2026-12-06T11:59:30Z" {
		t.Fatalf("identity_check = %v", a["identity_check"])
	}
	for name, c := range map[string]struct {
		running  bool
		end, out string
	}{
		"newest has no line, older had one": {true, end, "ok\n"},
		"substring":                         {true, end, "xgateway-assertion=enforce\n"},
		"extra text":                        {true, end, "gateway-assertion=enforce extra\n"},
		"upper case":                        {true, end, "gateway-assertion=ENFORCE\n"},
		"unknown value":                     {true, end, "gateway-assertion=maybe\n"},
		"two lines":                         {true, end, "gateway-assertion=enforce\ngateway-assertion=off\n"},
		"stopped":                           {false, end, "gateway-assertion=enforce\n"},
		"future":                            {true, "2026-12-07T12:00:00Z", "gateway-assertion=enforce\n"},
		"too long":                          {true, end, strings.Repeat("x", 5000) + "\ngateway-assertion=enforce\n"},
	} {
		if a := identityRun(t, c.running, c.end, c.out); a["identity_check"] != nil {
			t.Errorf("%s: identity_check = %v, want null", name, a["identity_check"])
		}
	}
}
