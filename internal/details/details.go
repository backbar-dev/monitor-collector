// Package details builds the optional files: what the server is built from,
// how it was updated, what runs on a schedule, and which vulnerabilities are
// known in its images. They are published only when the server's owner turns
// detailed publishing on.
//
// Some facts are the system's own files, which the collector reads itself:
// dpkg's status, apt's history, os-release. The rest need a program (apt,
// systemctl, fail2ban, docker), and the collector runs none, so Machine's
// vps-monitor-record writes them to a folder of host records from the jobs
// that already do that work. Every field is checked against a strict format
// and dropped when it does not fit. Nothing is copied whole.
package details

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// RecordSchema versions the host records.
const RecordSchema = "backbar.host-record/1"

// Bounds on what is read and published.
const (
	MaxRecordBytes = 4 << 20
	MaxDpkgBytes   = 32 << 20
	MaxPackages    = 5000
)

var (
	nameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	archRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,19}$`)
	versionRe  = regexp.MustCompile(`^(?:\d+:)?[0-9A-Za-z][0-9A-Za-z.+~-]{0,127}$`)
	wordRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .+-]{0,59}$`)
	commitRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	releaseRe  = regexp.MustCompile(`^v\d{4}\.\d{1,2}\.\d{1,2}(?:\.\d{1,3})?$`)
	labelRe    = regexp.MustCompile(`^v?[0-9][0-9A-Za-z.+-]{0,39}$`)
	githubRe   = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$`)
	imageRefRe = regexp.MustCompile(`^([a-z0-9][a-z0-9._/-]{0,199}(?::\d{1,5}/[a-z0-9._/-]{1,199})?)(?::([A-Za-z0-9_][A-Za-z0-9._-]{0,127}))?(?:@(sha256:[0-9a-f]{64}))?$`)
	serviceRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}$`)
	unitRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_@.:-]{0,119}\.(?:service|timer|mount|socket|slice|scope|path|swap|target|device|automount)$`)
	clockRe    = regexp.MustCompile(`^(?:[01]\d|2[0-3]):[0-5]\d$`)
)

// Source says where the details are read from.
type Source struct {
	Root     string // the root folder, except in a test
	ProcRoot string
	// SiteApplied is the file that holds the Machine commit last applied.
	SiteApplied string
	JobResults  string
	StateDir    string
	Guard       snapshot.Guard
	Now         time.Time
	// Titles are the names people see, by service.
	Titles map[string]string
	// Apps are the names of the apps' rows in services.json, by service.
	Apps map[string]string
}

func (s Source) path(p string) string   { return filepath.Join(s.Root, p) }
func (s Source) record(n string) string { return s.path("/var/lib/backbar-monitor/host-records/" + n) }
func (s Source) stamp() string          { return s.Now.UTC().Format(time.RFC3339) }

// Fingerprint names the state of the files at paths by size and
// modification time, so a file built from them can be used again.
func Fingerprint(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%d:%d;", st.Size(), st.ModTime().UnixNano())
		} else {
			b.WriteString("-;")
		}
	}
	return b.String()
}

type recordHead struct {
	Schema string `json:"schema"`
	Time   int64  `json:"time"`
}

// readRecord decodes one host record and returns when it was made.
func (s Source) readRecord(name string, v any) (time.Time, error) {
	data, err := bounded.ReadFileNoFollow(s.record(name), MaxRecordBytes)
	if err != nil {
		return time.Time{}, err
	}
	var h recordHead
	if err := json.Unmarshal(data, &h); err != nil {
		return time.Time{}, err
	}
	at := time.Unix(h.Time, 0).UTC()
	if h.Schema != RecordSchema || at.Year() < 2020 || at.After(s.Now.Add(10*time.Minute)) {
		return time.Time{}, fmt.Errorf("host record %s: wrong schema or time", name)
	}
	return at, json.Unmarshal(data, v)
}

// unix is a time in Unix seconds as a published time, or nil.
func (s Source) unix(t int64) *string {
	if t <= 0 {
		return nil
	}
	at := time.Unix(t, 0).UTC()
	if at.Year() < 2000 || at.Year() > 2200 {
		return nil
	}
	return snapshot.S(at.Format(time.RFC3339))
}

func match(re *regexp.Regexp, v string) *string {
	if v == "" || !re.MatchString(v) {
		return nil
	}
	return snapshot.S(v)
}

// repository is the page of a GitHub repository named by an image's source
// label, or "" when the label is anything else.
func repository(source string) string {
	m := githubRe.FindStringSubmatch(source)
	if m == nil || strings.Trim(m[2], ".") == "" {
		return ""
	}
	return "https://github.com/" + m[1] + "/" + m[2]
}

// CommitURL is the page of a commit, or nil when either part is not known.
func CommitURL(source, commit string) *string {
	repo := repository(source)
	if repo == "" || !commitRe.MatchString(commit) {
		return nil
	}
	return snapshot.S(repo + "/commit/" + commit)
}

// SplitImage is an image reference's name, tag and digest.
func SplitImage(ref string) (name string, tag, digest *string, ok bool) {
	m := imageRefRe.FindStringSubmatch(ref)
	if m == nil {
		return "", nil, nil, false
	}
	return m[1], match(regexp.MustCompile(`.`), m[2]), match(digestRe, m[3]), true
}

// Image describes the image a container runs, from its reference and labels.
func Image(ref, source, revision, version string) *snapshot.AppImage {
	name, tag, digest, ok := SplitImage(ref)
	if !ok {
		return nil
	}
	return &snapshot.AppImage{Name: name, Tag: tag, Digest: digest, Version: match(labelRe, version),
		Commit: match(commitRe, revision), CommitURL: CommitURL(source, revision)}
}
