package details

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

const (
	vulnsFile           = "vulnerabilities.json"
	maxFindingsPerImage = 300
	maxFindings         = 1500
)

var (
	vulnIDRe    = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,14}-[0-9A-Za-z-]{1,60}$`)
	vulnPkgRe   = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9@._/+-]{0,159}$`)
	vulnFixedRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~:, -]{0,159}$`)
)

type vulnRecord struct {
	Version  string `json:"version"`
	Database int64  `json:"database"`
	Images   []struct {
		Ref      string   `json:"ref"`
		Services []string `json:"services"`
		Scanned  bool     `json:"scanned"`
		Findings []struct {
			ID        string `json:"id"`
			Title     string `json:"title"`
			Package   string `json:"package"`
			Installed string `json:"installed"`
			Fixed     string `json:"fixed"`
			Severity  string `json:"severity"`
			FirstSeen string `json:"first_seen"`
		} `json:"findings"`
	} `json:"images"`
}

// VulnerabilitiesKey changes when vulnerabilities.json would.
func (s Source) VulnerabilitiesKey() string { return Fingerprint(s.record(vulnsFile)) + s.appsKey() }

// appsKey changes when the services' apps do.
func (s Source) appsKey() string {
	data, _ := json.Marshal(s.Apps) // a map's keys are sorted
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// Vulnerabilities is the last scan of the running images.
func (s Source) Vulnerabilities() snapshot.Vulnerabilities {
	d := snapshot.Vulnerabilities{Head: snapshot.NewHead(snapshot.KindVulnerabilities, s.stamp(), "Trivy, over the running images"),
		Tool: snapshot.Tool{Name: "trivy"}, Severities: []string{"critical", "high"}, Images: []snapshot.ScannedImage{},
		Repeat: snapshot.Repeat{Text: "Anyone can scan the same public image with Trivy.", Command: "trivy image <image>@<digest>", URL: "https://trivy.dev/"}}
	var rec vulnRecord
	at, err := s.readRecord(vulnsFile, &rec)
	if err != nil {
		d.Status, d.Reason = statusGap(err)
		return d
	}
	d.MeasuredAt = at.Format(time.RFC3339)
	d.Completed = snapshot.S(d.MeasuredAt)
	d.Tool.Version = match(labelRe, rec.Version)
	if d.DatabaseUpdatedAt = s.unix(rec.Database); d.DatabaseUpdatedAt == nil {
		d.Miss("database_updated_at", "The scan did not record the age of its vulnerability database.")
	}
	left, unread, titles, versions := maxFindings, 0, 0, 0
	for _, im := range rec.Images {
		name, _, digest, ok := SplitImage(im.Ref)
		if !ok || !s.Guard.Text("image", name) || len(d.Images) >= 100 {
			unread++
			continue
		}
		x := snapshot.ScannedImage{Image: name, Digest: digest, Apps: []string{}, Services: []string{}, Scanned: im.Scanned, Findings: []snapshot.Finding{}}
		if im.Services == nil {
			x.Services, x.Apps = nil, nil
		}
		for _, sv := range im.Services {
			if serviceRe.MatchString(sv) {
				x.Services = append(x.Services, sv)
				if n := s.Apps[sv]; n != "" && !slices.Contains(x.Apps, n) {
					x.Apps = append(x.Apps, n)
				}
			}
		}
		if im.Scanned {
			x.Counts = &snapshot.FindingCounts{}
		}
		for _, f := range im.Findings {
			sev := strings.ToLower(f.Severity)
			if !im.Scanned || (sev != "critical" && sev != "high") {
				continue
			}
			if sev == "critical" {
				x.Counts.Critical++
			} else {
				x.Counts.High++
			}
			fixed := match(vulnFixedRe, f.Fixed)
			if f.Fixed != "" {
				x.Counts.Fixable++
			}
			if !vulnIDRe.MatchString(f.ID) || !vulnPkgRe.MatchString(f.Package) || !versionRe.MatchString(f.Installed) ||
				!s.Guard.Text("package", f.Package) || !s.Guard.Text("installed", f.Installed) {
				x.FindingsLeftOut++
				continue
			}
			o := snapshot.Finding{ID: f.ID, Package: f.Package, Installed: f.Installed, Fixed: fixed, Severity: sev, FirstSeen: match(dateRe, f.FirstSeen)}
			if fixed != nil && !s.Guard.Text("fixed", *fixed) {
				o.Fixed = nil
			}
			if o.Fixed == nil && f.Fixed != "" {
				versions++
			}
			if t := strings.Join(strings.Fields(f.Title), " "); t != "" {
				if len(t) <= 400 && s.Guard.Text("title", t) {
					o.Title = snapshot.S(t)
				} else {
					titles++
				}
			}
			if strings.HasPrefix(f.ID, "CVE-") {
				o.URL = snapshot.S("https://avd.aquasec.com/nvd/" + strings.ToLower(f.ID))
			} else if strings.HasPrefix(f.ID, "GHSA-") {
				o.URL = snapshot.S("https://github.com/advisories/" + f.ID)
			}
			x.Findings = append(x.Findings, o)
		}
		sort.SliceStable(x.Findings, func(a, b int) bool {
			p, q := x.Findings[a], x.Findings[b]
			if p.Severity != q.Severity {
				return p.Severity == "critical"
			}
			return p.ID < q.ID
		})
		if keep := min(maxFindingsPerImage, left); len(x.Findings) > keep {
			x.FindingsLeftOut += len(x.Findings) - keep
			x.Findings = x.Findings[:keep]
		}
		left -= len(x.Findings)
		d.Images = append(d.Images, x)
	}
	if unread > 0 {
		d.Miss("images", fmt.Sprintf("%d images were left out, because their results could not be read.", unread))
	}
	if titles > 0 {
		d.Miss("images.findings.title", fmt.Sprintf("%d findings have no title here, because it is too long or could hold an address or a name.", titles))
	}
	if versions > 0 {
		d.Miss("images.findings.fixed", fmt.Sprintf("%d findings have a fixed version that cannot be shown. They count as fixable.", versions))
	}
	return d
}
