package sources

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
)

// CatalogueSchema is the texts of one suite's checks, as a Machine release
// ships them in ansible/cis/catalogue.
const CatalogueSchema = "backbar.check-catalogue/1"

const maxCatalogueBytes = 3 << 19 // 1.5 MB, below the limit of a published file

var catalogueName = regexp.MustCompile(`^[a-z][a-z-]{1,39}$`)

// LoadCatalogue reads the texts of a suite. They are the same on every server
// and public with the release, so they are checked for their form here, and
// for this server's own names when they are published.
func LoadCatalogue(dir, suite string) (*snapshot.CheckCatalogue, error) {
	if !catalogueName.MatchString(suite) {
		return nil, fmt.Errorf("%w: suite %q", ErrMalformed, suite)
	}
	data, err := bounded.ReadFile(filepath.Join(dir, suite+".json"), maxCatalogueBytes)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c snapshot.CheckCatalogue
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if c.Schema != CatalogueSchema || c.Suite != suite || len(c.Checks) == 0 || len(c.Checks) > MaxRules {
		return nil, fmt.Errorf("%w: these are not the texts of %s", ErrMalformed, suite)
	}
	if c.Source.Licence == "" || c.Source.Notice == "" {
		return nil, fmt.Errorf("%w: the texts of %s have no licence notice", ErrMalformed, suite)
	}
	for id, t := range c.Checks {
		if (t.Needs == "") != (t.WhenOff == "") {
			return nil, fmt.Errorf("%w: %s names a setting without its text, or a text without its setting", ErrMalformed, id)
		}
	}
	for _, l := range c.LeftOut {
		if _, both := c.Checks[l.ID]; both || l.Reason == "" {
			return nil, fmt.Errorf("%w: %s is left out and checked, or has no reason", ErrMalformed, l.ID)
		}
	}
	return &c, nil
}

// describe fills a result's title, section and severity from the catalogue,
// and reports whether the check is left out there.
func describe(c *snapshot.CheckCatalogue, r *snapshot.Result) (leftOut bool) {
	if c == nil {
		return false
	}
	if c.Without(r.ID) {
		return true
	}
	if t, ok := c.Checks[r.ID]; ok {
		r.Title, r.Section, r.Severity = t.Title, t.Section, t.Severity
	}
	return false
}
