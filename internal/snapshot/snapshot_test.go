package snapshot

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuardRefusesLeaks(t *testing.T) {
	g := Guard{Literals: []string{"vm-fixture-7", "192.0.2.10", "jsmith"}}
	bad := map[string]string{
		"ipv4":           `{"x":"from 203.0.113.5 port 22"}`,
		"ipv6":           `{"x":"fe80::5055:55ff:fe9c:b77a"}`,
		"path":           `{"x":"see /var/lib/vps-deploy/history"}`,
		"path in reason": `{"reason":"open /etc/shadow: denied"}`,
		"hostname":       `{"x":"vm-fixture-7 said no"}`,
		"username":       `{"x":"jsmith signed in"}`,
		"secret":         `{"x":"SECRET token=abc"}`,
		"aws key":        `{"x":"` + "AKIA" + "ABCDEFGHIJKLMNOP" + `"}`, // built here so the secret scanner does not flag the test
		"email":          `{"x":"someone@example.invalid"}`,
		"in a key":       `{"vm-fixture-7":1}`,
		"title ip":       `{"title":"host 198.51.100.1"}`,
	}
	for name, s := range bad {
		if err := g.Check([]byte(s)); err == nil {
			t.Errorf("%s: not refused: %s", name, s)
		}
	}
	good := []string{
		`{"title":"Verify Permissions on /etc/passwd File"}`,
		`{"x":"cpe:/a:redhat:openscap:1.3.9"}`,
		`{"x":"ssg 0.1.83"}`,
		`{"x":"2026-12-06T10:31:05Z"}`,
		`{"sha":"3f9c0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7"}`,
		`{"x":"jsmithson is a different word"}`,
		`{"x":"share of all cores"}`,
	}
	for _, s := range good {
		if err := g.Check([]byte(s)); err != nil {
			t.Errorf("refused a safe value %s: %v", s, err)
		}
	}
}

func TestBuilderRefusals(t *testing.T) {
	b := NewBuilder(Guard{Literals: []string{"secret-host"}})
	if err := b.Add("../escape.json", map[string]string{}); err == nil {
		t.Error("a path outside the snapshot was accepted")
	}
	if err := b.Add("manifest.json", map[string]string{}); err == nil {
		t.Error("manifest.json may only be written by Publish")
	}
	if err := b.Add("summary.json", map[string]string{"x": strings.Repeat("a", MaxFileBytes)}); err == nil {
		t.Error("an oversized file was accepted")
	}
	if err := b.Add("summary.json", map[string]string{"x": "secret-host"}); err == nil {
		t.Error("a leak was accepted")
	}
}

func TestPublishLeavesPreviousOnFailure(t *testing.T) {
	out := t.TempDir()
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	b := NewBuilder(Guard{})
	if err := b.Add("summary.json", map[string]string{"a": "1"}); err != nil {
		t.Fatal(err)
	}
	first, err := b.Publish(out, now, "test", 3)
	if err != nil {
		t.Fatal(err)
	}
	// Publishing the same second again is refused, and current is unchanged.
	if _, err := b.Publish(out, now, "test", 3); err == nil {
		t.Error("a second snapshot with the same stamp was accepted")
	}
	link, _ := os.Readlink(filepath.Join(out, "current"))
	if filepath.Join(out, link) != first {
		t.Errorf("current moved to %s", link)
	}
	entries, _ := os.ReadDir(filepath.Join(out, "snapshots"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Errorf("a temporary folder was left: %s", e.Name())
		}
	}
}

// Four numbers with dots are an address, except where the field's own strict
// format says that they are a version or a benchmark's section.
func TestDottedNumbersOnlyInTheirOwnFields(t *testing.T) {
	g := Guard{Literals: []string{"203.0.113.9"}}
	for _, ok := range []string{`{"version":"1.2.3.4"}`, `{"from":"2:1.2.3.4-1ubuntu1"}`, `{"section":"1.1.2.1"}`, `{"detail":"/var is on its own disk"}`,
		`{"exception":{"reason":"/var shares the only disk"}}`,
		`{"unit":"getty@tty1.service"}`, `{"title":"name@instance.service"}`, `{"tag":"1.2.3.4"}`, `{"detail":"the add:: call and std::string"}`,
		`{"fixed":"2.9.10.7, 2.8.11.5"}`, `{"detail":"basic authentication is off"}`, `{"detail":"bearer authentication is off"}`, `{"detail":"see https://example.org/a@b"}`} {
		if err := g.Check([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"name":"1.2.3.4"}`, `{"version":"at 1.2.3.4"}`, `{"version":"203.0.113.9"}`, `{"title":"1.2.3.4, 1.2.3.5"}`,
		`{"section":"192.0.2.1"}`, `{"detail":"from 192.0.2.1"}`, `{"exception":{"reason":"from 192.0.2.1"}}`, `{"reason":"open /etc/shadow: denied"}`,
		`{"unit":"ssh@7-203.0.113.9:22-198.51.100.7:5555.service"}`, `{"title":"ssh@7-203.0.113.9:22-198.51.100.7:5555.service"}`,
		`{"detail":"peer:198.51.100.7"}`, `{"detail":"v198.51.100.7"}`, `{"detail":"from-198.51.100.7"}`, `{"title":"x:198.51.100.7"}`,
		`{"detail":"allows 2001:db8::/32"}`, `{"detail":"on fd12:3456::"}`, `{"detail":"2001::"}`, `{"detail":"fe80::"}`,
		`{"detail":"postgres://app:hunter2@db/app"}`, `{"detail":"https://token@example/x"}`, `{"detail":"sent Bearer abc123"}`,
		`{"detail":"authorization: bearer abcdefghijklmnopqrstuv"}`,
		`{"detail":"Authorization: Basic dXNlcjpwYXNz"}`, `{"detail":"\"authorization\": \"basic abc\""}`, `{"detail":"sent Basic dXNlcjpwYXNzdw=="}`,
		`{"detail":"postgres://app:hun/ter2@db/app"}`, `{"detail":"https://:a/b@db"}`,
		`{"fixed":"2.9.10.7, peer 198.51.100.7"}`, `{"version":"2.9.10.7, 2.8.11.5"}`,
		`{"unit":"backup@db1.example.service"}`, `{"detail":"name@instance.service"}`} {
		if g.Check([]byte(bad)) == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
