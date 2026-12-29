package details

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// ReadPackages lists what dpkg has installed, and counts the installed
// packages whose entry could not be understood.
func ReadPackages(path string) (list []snapshot.Package, unread int, err error) {
	f, err := bounded.Open(path, MaxDpkgBytes)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	var out []snapshot.Package
	var p snapshot.Package
	installed := false
	flush := func() {
		if !installed {
			// Removed, or only its settings are left.
		} else if nameRe.MatchString(p.Name) && versionRe.MatchString(p.Version) && archRe.MatchString(p.Architecture) {
			p.UpdateState = snapshot.UpdateNotChecked
			out = append(out, p)
		} else {
			unread++
		}
		p, installed = snapshot.Package{}, false
	}
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		line, isPrefix, err := r.ReadLine()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, 0, err
		}
		if len(line) == 0 {
			flush()
			if len(out) > MaxPackages {
				return nil, 0, errors.New("too many packages")
			}
		} else if c := line[0]; c == 'P' || c == 'V' || c == 'A' || c == 'S' {
			s := string(line)
			if v, ok := strings.CutPrefix(s, "Package: "); ok {
				p.Name = v
			} else if v, ok := strings.CutPrefix(s, "Version: "); ok {
				p.Version = v
			} else if v, ok := strings.CutPrefix(s, "Architecture: "); ok {
				p.Architecture = v
			} else if v, ok := strings.CutPrefix(s, "Status: "); ok {
				installed = strings.HasSuffix(v, " installed")
			}
		}
		for isPrefix && err == nil {
			_, isPrefix, err = r.ReadLine()
		}
	}
	flush()
	if len(out) == 0 {
		return nil, 0, errors.New("dpkg's status lists no package")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Architecture < out[j].Architecture
	})
	return out, unread, nil
}

type packageRecord struct {
	// Checked is when apt last fetched every package list, or 0.
	Checked  int64 `json:"checked"`
	Packages map[string]struct {
		Version  string `json:"version"`
		Origin   string `json:"origin"`
		Update   string `json:"update"`
		Security bool   `json:"security"`
		Phased   bool   `json:"phased"`
	} `json:"packages"`
	Policy *struct {
		Automatic   bool     `json:"automatic"`
		Sources     []string `json:"sources"`
		Restart     bool     `json:"restart"`
		RestartTime string   `json:"restart_time"`
	} `json:"policy"`
}

const (
	dpkgStatus     = "/var/lib/dpkg/status"
	packagesRecord = "packages.json"
)

// PackagesKey changes when packages.json would.
func (s Source) PackagesKey() string {
	return Fingerprint(s.path(dpkgStatus), s.record(packagesRecord))
}

// Packages is every installed package, joined to what apt last said of its
// origin and update.
func (s Source) Packages() snapshot.Packages {
	d := snapshot.Packages{Head: snapshot.NewHead(snapshot.KindPackages, s.stamp(), "package database and apt"),
		UpdatesStatus: snapshot.NotMeasured, Packages: []snapshot.Package{},
		Counts: snapshot.PackageCounts{ByOrigin: map[string]int{}}}
	list, unread, err := ReadPackages(s.path(dpkgStatus))
	if err != nil {
		d.Status, d.Reason = snapshot.Unavailable, "The package database could not be read."
		return d
	}
	if st, err := os.Stat(s.path(dpkgStatus)); err == nil {
		d.MeasuredAt = st.ModTime().UTC().Format(time.RFC3339)
	}
	if unread > 0 {
		d.Miss("packages", fmt.Sprintf("%d installed packages were left out, because their entries could not be read.", unread))
	}
	var rec packageRecord
	at, err := s.readRecord(packagesRecord, &rec)
	checked := err == nil && rec.Checked <= at.Unix() && s.unix(rec.Checked) != nil
	if checked {
		d.UpdatesStatus, d.UpdatesCheckedAt = snapshot.Measured, s.unix(rec.Checked)
	} else if err == nil {
		d.Miss("updates_checked_at", "The server has no record of a complete check for updates.")
	} else if errors.Is(err, fs.ErrNotExist) {
		d.Miss("updates_checked_at", "The server has not asked apt about its packages yet.")
	} else {
		d.UpdatesStatus = snapshot.Unavailable
		d.Miss("updates_checked_at", "What apt said about the packages could not be read.")
	}
	waiting, security := 0, 0
	for i := range list {
		p := &list[i]
		r, ok := rec.Packages[p.Name+":"+p.Architecture]
		if ok {
			switch r.Origin {
			case "Ubuntu", "Docker":
				p.Origin = snapshot.S(r.Origin)
			case "":
			default:
				p.Origin = snapshot.S("other")
			}
		}
		// What apt said holds only for the version it said it of.
		if checked && ok && r.Version == p.Version && (r.Update == "" || versionRe.MatchString(r.Update)) {
			p.UpdateState = snapshot.UpdateCurrent
			if r.Update != "" {
				p.UpdateState = snapshot.UpdateWaiting
				p.Update = &snapshot.PackageUpdate{Version: r.Update, Security: r.Security, Phased: r.Phased}
				waiting++
				if r.Security {
					security++
				}
			}
		} else {
			d.Counts.NotChecked++
		}
		if p.Origin != nil {
			d.Counts.ByOrigin[*p.Origin]++
		}
	}
	d.Packages, d.Counts.Installed = list, len(list)
	if d.UpdatesStatus == snapshot.Measured {
		d.Counts.UpdatesWaiting, d.Counts.SecurityUpdatesWaiting = snapshot.I(waiting), snapshot.I(security)
	}
	return d
}
