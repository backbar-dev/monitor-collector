package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Bounds on what is published.
const (
	MaxFileBytes     = 2 << 20  // one evidence file
	MaxSnapshotBytes = 16 << 20 // a whole snapshot
	MaxFiles         = 400
)

// relPathRe is the shape of every path inside a snapshot.
var relPathRe = regexp.MustCompile(`^(?:[a-z]+\.json|assurance/index\.json|assurance/[a-z0-9-]+/[A-Za-z0-9-]+\.json|records/index\.json|records/[a-z0-9][a-z0-9._-]{2,119}\.json)$`)

// Builder collects the encoded files of one snapshot.
type Builder struct {
	guard Guard
	files map[string][]byte
	total int
}

// NewBuilder returns a builder that runs every file through guard.
func NewBuilder(guard Guard) *Builder {
	return &Builder{guard: guard, files: map[string][]byte{}}
}

// Add encodes v as the file at rel, refusing a bad path, an oversized file or
// a leak.
func (b *Builder) Add(rel string, v any) error {
	if !relPathRe.MatchString(rel) || rel == "manifest.json" {
		return fmt.Errorf("snapshot: refusing file name %q", rel)
	}
	if _, dup := b.files[rel]; dup {
		return fmt.Errorf("snapshot: %s added twice", rel)
	}
	if len(b.files) >= MaxFiles {
		return fmt.Errorf("snapshot: more than %d files", MaxFiles)
	}
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxFileBytes {
		return fmt.Errorf("snapshot: %s is %d bytes, over the %d limit", rel, len(data), MaxFileBytes)
	}
	if err := b.guard.Check(data); err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	b.total += len(data)
	if b.total > MaxSnapshotBytes {
		return fmt.Errorf("snapshot: over %d bytes in all", MaxSnapshotBytes)
	}
	b.files[rel] = data
	return nil
}

// Clean reports whether v would pass the leak check, without adding it.
// It lets one record be refused alone rather than refusing the snapshot.
func (b *Builder) Clean(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.guard.Check(data)
}

// Publish writes the snapshot under outDir/snapshots/<stamp>, then points
// outDir/current at it with an atomic rename, then keeps only the newest
// keep snapshots. A failure at any step leaves the previous snapshot
// published.
func (b *Builder) Publish(outDir string, now time.Time, collector string, keep int) (string, error) {
	if keep < 2 {
		keep = 2
	}
	snaps := filepath.Join(outDir, "snapshots")
	if err := os.MkdirAll(snaps, 0o755); err != nil {
		return "", err
	}
	stamp := now.UTC().Format("2006-01-02T15-04-05Z")
	final := filepath.Join(snaps, stamp)
	if _, err := os.Lstat(final); err == nil {
		return "", fmt.Errorf("snapshot: %s already exists", stamp)
	}
	tmp, err := os.MkdirTemp(snaps, ".tmp-")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o755); err != nil {
		return "", err
	}

	names := make([]string, 0, len(b.files))
	for n := range b.files {
		names = append(names, n)
	}
	sort.Strings(names)
	man := Manifest{Schema: ManifestSchema, Kind: KindManifest, RunSchema: Schema,
		GeneratedAt: now.UTC().Format(time.RFC3339), Collector: collector}
	for _, n := range names {
		data := b.files[n]
		if err := writeFile(filepath.Join(tmp, n), data); err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		man.Files = append(man.Files, ManifestFile{Path: n, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))})
	}
	mdata, err := json.MarshalIndent(man, "", " ")
	if err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(tmp, "manifest.json"), append(mdata, '\n')); err != nil {
		return "", err
	}
	if err := syncDir(tmp); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, final); err != nil {
		return "", err
	}
	ok = true
	if err := syncDir(snaps); err != nil {
		return "", err
	}

	// Point current at the new snapshot: a new link under a temporary name,
	// renamed over the old one, so a reader sees either the old or the new.
	link := filepath.Join(outDir, "current")
	tmpLink := filepath.Join(outDir, ".current-"+stamp)
	os.Remove(tmpLink)
	if err := os.Symlink(filepath.Join("snapshots", stamp), tmpLink); err != nil {
		return "", err
	}
	if err := os.Rename(tmpLink, link); err != nil {
		os.Remove(tmpLink)
		return "", err
	}
	if err := syncDir(outDir); err != nil {
		return "", err
	}
	prune(snaps, stamp, keep)
	return final, nil
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

var stampRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z$`)

// prune removes all but the newest keep snapshots, never the current one,
// and any temporary folder left by a run that died.
func prune(snaps, current string, keep int) {
	entries, err := os.ReadDir(snaps)
	if err != nil {
		return
	}
	var stamps []string
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, ".tmp-") {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
				os.RemoveAll(filepath.Join(snaps, n))
			}
			continue
		}
		if stampRe.MatchString(n) {
			stamps = append(stamps, n)
		}
	}
	sort.Strings(stamps)
	for i := 0; i < len(stamps)-keep; i++ {
		if stamps[i] != current {
			os.RemoveAll(filepath.Join(snaps, stamps[i]))
		}
	}
}
