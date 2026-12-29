package host

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// Container is what the collector learns about one container. The optional public inventory uses Docker's name for standalone containers.
// Environment, mounts and commands are never kept.
type Container struct {
	Name     string
	ID       string
	Project  string
	Service  string
	Running  bool
	Restarts int
	// From the container's cgroup, when it is running.
	MemoryBytes uint64
	HasMemory   bool
	OOMKills    uint64
	HasOOMKills bool
	// Image is the container's image ID (sha256:<hex>), as Docker records it.
	Image string
	// StartedAt is when the container last started, and FinishedAt when it
	// last stopped, as Docker records them.
	StartedAt  string
	FinishedAt string
	// HealthEnd and HealthOutput are the newest healthcheck run's end time
	// and output, as Docker records them; empty when there is none.
	HealthEnd    string
	HealthOutput string
	// Revision is the image's org.opencontainers.image.revision label, and
	// Declaration its org.vps-app-kit.declaration label, both unchecked.
	Revision            string
	Declaration         string
	DeclarationTooLarge bool
	// Host is what hostconfig.json sets; HostOK is false when the file could
	// not be read.
	Host   HostConfig
	HostOK bool
	// Ref is the image reference the container was made from, User the
	// account number it runs as, Source and Version the image's labels,
	// AppArmor its profile, and Health its health now. All are unchecked.
	Ref, User, Source, Version, AppArmor, Health string
}

// HostConfig is the part of hostconfig.json the collector reads: the
// container's limits and privileges, never its mounts or ports.
type HostConfig struct {
	Memory         int64    `json:"Memory"`
	PidsLimit      *int64   `json:"PidsLimit"`
	ReadonlyRootfs bool     `json:"ReadonlyRootfs"`
	SecurityOpt    []string `json:"SecurityOpt"`
	CapDrop        []string `json:"CapDrop"`
	CapAdd         []string `json:"CapAdd"`
	Privileged     bool     `json:"Privileged"`
	NetworkMode    string   `json:"NetworkMode"`
}

// Labels the collector reads from a container's configuration. Docker copies
// an image's labels into each container's, so these are the image's.
const (
	RevisionLabel    = "org.opencontainers.image.revision"
	SourceLabel      = "org.opencontainers.image.source"
	VersionLabel     = "org.opencontainers.image.version"
	DeclarationLabel = "org.vps-app-kit.declaration"
	// MaxDeclarationBytes is the largest declaration read, as the kit sets.
	MaxDeclarationBytes = 64 << 10
	// MaxHostConfigBytes bounds hostconfig.json.
	MaxHostConfigBytes = 256 << 10
)

// MaxContainers bounds how many containers one run reads.
const MaxContainers = 300

var idRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// The parts of config.v2.json the collector decodes. Everything else in the
// file, including the environment, is skipped by the decoder.
type dockerMeta struct {
	Name            string `json:"Name"`
	Image           string `json:"Image"`
	AppArmorProfile string `json:"AppArmorProfile"`
	State           struct {
		Running    *bool  `json:"Running"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
			Log    []struct {
				End    string `json:"End"`
				Output string `json:"Output"`
			} `json:"Log"`
		} `json:"Health"`
	} `json:"State"`
	RestartCount int `json:"RestartCount"`
	Config       struct {
		Labels map[string]string `json:"Labels"`
		Image  string            `json:"Image"`
		User   string            `json:"User"`
	} `json:"Config"`
}

// ErrInventoryIncomplete prevents a partial scan from looking like a smaller host.
var ErrInventoryIncomplete = errors.New("incomplete container metadata")

// ReadContainers lists containers from dockerRoot/containers and joins each
// to its cgroup under cgroupRoot. It supports both cgroup v2 layouts Docker
// uses: system.slice/docker-<id>.scope (the systemd driver) and docker/<id>
// (the cgroupfs driver).
func ReadContainers(dockerRoot, cgroupRoot string) ([]Container, error) {
	dir := filepath.Join(dockerRoot, "containers")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	cg := cgroupDirs(cgroupRoot)
	var out []Container
	for _, e := range entries {
		id := e.Name()
		if !idRe.MatchString(id) || !e.IsDir() {
			continue
		}
		if len(out) >= MaxContainers {
			return nil, ErrInventoryIncomplete
		}
		data, err := bounded.ReadFile(filepath.Join(dir, id, "config.v2.json"), 1<<20)
		var m dockerMeta
		if err != nil || json.Unmarshal(data, &m) != nil || m.State.Running == nil {
			return nil, ErrInventoryIncomplete
		}
		c := Container{
			Name:       strings.TrimPrefix(m.Name, "/"),
			ID:         id,
			Project:    m.Config.Labels["com.docker.compose.project"],
			Service:    m.Config.Labels["com.docker.compose.service"],
			Running:    *m.State.Running,
			Restarts:   m.RestartCount,
			Image:      m.Image,
			StartedAt:  m.State.StartedAt,
			FinishedAt: m.State.FinishedAt,
			Revision:   m.Config.Labels[RevisionLabel],
			Ref:        m.Config.Image,
			User:       m.Config.User,
			Source:     m.Config.Labels[SourceLabel],
			Version:    m.Config.Labels[VersionLabel],
			AppArmor:   m.AppArmorProfile,
		}
		if h := m.State.Health; h != nil {
			c.Health = h.Status
			if len(h.Log) > 0 {
				last := h.Log[len(h.Log)-1]
				c.HealthEnd, c.HealthOutput = last.End, last.Output
			}
		}
		if d := m.Config.Labels[DeclarationLabel]; len(d) <= MaxDeclarationBytes {
			c.Declaration = d
		} else {
			c.DeclarationTooLarge = true
		}
		if hc, err := bounded.ReadFile(filepath.Join(dir, id, "hostconfig.json"), MaxHostConfigBytes); err == nil {
			c.HostOK = json.Unmarshal(hc, &c.Host) == nil
		}
		if p, ok := cg[id]; ok && c.Running {
			c.MemoryBytes, c.HasMemory = workingSet(p)
			c.OOMKills, c.HasOOMKills = oomKills(p)
		}
		out = append(out, c)
	}
	return out, nil
}

var scopeRe = regexp.MustCompile(`^docker-([0-9a-f]{64})\.scope$`)

const maxCgroupDepth = 6

// cgroupDirs maps container IDs to their cgroup directories, looking no more
// than maxCgroupDepth levels down.
func cgroupDirs(root string) map[string]string {
	found := map[string]string{}
	root = filepath.Clean(root)
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		depth := 0
		if rel != "." {
			depth = strings.Count(rel, string(filepath.Separator)) + 1
		}
		// Slice names nest: a container in vps-noswap-front.slice is under
		// vps.slice/vps-noswap.slice/vps-noswap-front.slice.
		if depth > maxCgroupDepth {
			return fs.SkipDir
		}
		name := d.Name()
		if m := scopeRe.FindStringSubmatch(name); m != nil {
			found[m[1]] = p
			return fs.SkipDir
		}
		if idRe.MatchString(name) && filepath.Base(filepath.Dir(p)) == "docker" {
			found[name] = p
			return fs.SkipDir
		}
		return nil
	})
	return found
}

// workingSet is memory.current less inactive file cache, which is what
// `docker stats` reports and what the kernel would reclaim first.
func workingSet(dir string) (uint64, bool) {
	cur, err := readUint(filepath.Join(dir, "memory.current"))
	if err != nil {
		return 0, false
	}
	stat, err := bounded.ReadFile(filepath.Join(dir, "memory.stat"), 64<<10)
	if err != nil {
		return cur, true
	}
	inactive, _ := statField(stat, "inactive_file")
	if inactive > cur {
		return cur, true
	}
	return cur - inactive, true
}

func oomKills(dir string) (uint64, bool) {
	data, err := bounded.ReadFile(filepath.Join(dir, "memory.events"), 16<<10)
	if err != nil {
		return 0, false
	}
	return statField(data, "oom_kill")
}

func statField(data []byte, key string) (uint64, bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[0] == key {
			v, err := strconv.ParseUint(f[1], 10, 64)
			return v, err == nil
		}
	}
	return 0, false
}

func readUint(path string) (uint64, error) {
	data, err := bounded.ReadFile(path, 64)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
}
