package host

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLiveDocker holds every value read from Docker's own files against what
// a real Docker answers for the same containers (scripts/live-docker.sh). A
// value that Docker keeps only in memory cannot pass here.
func TestLiveDocker(t *testing.T) {
	answers := os.Getenv("LIVE_DOCKER_INSPECT")
	if answers == "" {
		t.Skip("run scripts/live-docker.sh")
	}
	data, err := os.ReadFile(answers)
	if err != nil {
		t.Fatal(err)
	}
	var want []struct {
		ID, Name, Image, AppArmorProfile string
		RestartCount                     int
		State                            struct {
			Running               bool
			StartedAt, FinishedAt string
		}
		Config struct {
			Image, User string
			Labels      map[string]string
		}
		HostConfig HostConfig
	}
	if err := json.Unmarshal(data, &want); err != nil || len(want) == 0 {
		t.Fatalf("docker inspect: %d containers, %v", len(want), err)
	}
	got, err := ReadContainers(os.Getenv("LIVE_DOCKER_ROOT"), "/sys/fs/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		i := slices.IndexFunc(got, func(c Container) bool { return c.ID == w.ID })
		if i < 0 {
			t.Errorf("%s: not read", w.Name)
			continue
		}
		g := got[i]
		same := func(what string, a, b any) {
			if !reflect.DeepEqual(a, b) {
				t.Errorf("%s: %s is %v in Docker's file and %v in its answer", w.Name, what, a, b)
			}
		}
		at := func(s string) int64 { x, _ := time.Parse(time.RFC3339Nano, s); return x.UnixNano() }
		same("name", g.Name, strings.TrimPrefix(w.Name, "/"))
		same("image", g.Image, w.Image)
		same("reference", g.Ref, w.Config.Image)
		same("user", g.User, w.Config.User)
		same("service", g.Service, w.Config.Labels["com.docker.compose.service"])
		same("project", g.Project, w.Config.Labels["com.docker.compose.project"])
		same("revision", g.Revision, w.Config.Labels[RevisionLabel])
		same("version", g.Version, w.Config.Labels[VersionLabel])
		same("AppArmor profile", g.AppArmor, w.AppArmorProfile)
		same("running", g.Running, w.State.Running)
		same("restarts", g.Restarts, w.RestartCount)
		same("start", at(g.StartedAt), at(w.State.StartedAt))
		same("stop", at(g.FinishedAt), at(w.State.FinishedAt))
		same("limits and privileges", g.Host, w.HostConfig)
		same("memory", g.HasMemory, w.State.Running)
		same("memory kills", g.HasOOMKills, w.State.Running)
	}
}
