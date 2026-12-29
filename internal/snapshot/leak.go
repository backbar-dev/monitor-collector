package snapshot

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// Guard is the last check before anything is published. The collector builds
// every field from allowlisted sources, so this should never fire; it exists
// so that a mistake in a parser refuses the snapshot rather than publishing a
// host's identity. It walks every string in the encoded file.
type Guard struct {
	// Literals are this host's own identifiers: hostname, FQDN, every
	// interface address, the machine ID and human account names. Matching
	// is case-insensitive; a name matches only as a whole word.
	Literals []string
}

var (
	ipv4Re = regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`)
	// An IPv6 address with at least three groups, or a compressed one.
	ipv6Re = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|(?i)\b[0-9a-f]{1,4}::(?:[0-9a-f]{1,4}:?){1,6}\b`)
	// An absolute path into the host's filesystem.
	pathRe = regexp.MustCompile(`(?:^|[\s"'(=:])/(?:etc|var|home|root|opt|usr|run|tmp|proc|sys|srv|mnt|boot|dev|lib|snap)(?:/|\b)`)
	// Anything shaped like a credential.
	secretRe = regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api[_-]?key|private key|BEGIN [A-Z ]*KEY)\s*[:=]|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{20,}|eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}`)
	emailRe  = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
)

// titleKeys may carry benchmark text, which names standard paths such as
// /etc/passwd in every copy of the benchmark. They are exempt from the path
// rule only; every other rule still applies.
// The same holds for a check's own words about what it found, and for the
// reason Machine's public register gives for an exception.
var titleKeys = map[string]bool{"title": true, "detail": true, "exception.reason": true}

// versionKeys hold software versions, and some versions are four numbers
// with dots. A value there is exempt from the IPv4 rule only when the whole
// of it is a version in Debian's format; the host's own addresses are still
// refused, as literals.
var versionKeys = map[string]bool{"version": true, "from": true, "to": true, "installed": true, "fixed": true}

var debVersionRe = regexp.MustCompile(`^(?:\d+:)?[0-9A-Za-z][0-9A-Za-z.+~-]{0,127}$`)

// Check returns an error naming the first field that looks like it leaks a
// host identifier, an address, a path or a secret.
func (g Guard) Check(encoded []byte) error {
	var v any
	if err := json.Unmarshal(encoded, &v); err != nil {
		return fmt.Errorf("leak check: not JSON: %w", err)
	}
	return g.walk(v, "$", "")
}

// Text reports whether one free-text value may be published under key.
func (g Guard) Text(key, s string) bool { return g.str(s, key, key) == nil }

// sectionRe is a benchmark's section, such as 1.1.2.1.
var sectionRe = regexp.MustCompile(`^[0-9]{1,2}(?:\.[0-9]{1,2}){1,5}$`)

func (g Guard) walk(v any, at, key string) error {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if err := g.str(k, at+"<key>", ""); err != nil {
				return err
			}
			child := k
			if key == "exception" && k == "reason" {
				child = "exception.reason"
			}
			if err := g.walk(x, at+"."+k, child); err != nil {
				return err
			}
		}
	case []any:
		for i, x := range t {
			if err := g.walk(x, fmt.Sprintf("%s[%d]", at, i), key); err != nil {
				return err
			}
		}
	case string:
		return g.str(t, at, key)
	}
	return nil
}

func (g Guard) str(s, at, key string) error {
	if ipv4Re.MatchString(s) && !versionLike(s) && !(versionKeys[key] && debVersionRe.MatchString(s)) &&
		!(key == "section" && sectionRe.MatchString(s)) {
		return fmt.Errorf("leak check: %s holds an IPv4 address", at)
	}
	if ipv6Re.MatchString(s) && !hexDigestLike(s) {
		return fmt.Errorf("leak check: %s holds an IPv6 address", at)
	}
	if !titleKeys[key] && pathRe.MatchString(s) {
		return fmt.Errorf("leak check: %s holds a filesystem path", at)
	}
	if secretRe.MatchString(s) {
		return fmt.Errorf("leak check: %s looks like a credential", at)
	}
	if emailRe.MatchString(s) {
		return fmt.Errorf("leak check: %s holds an email address", at)
	}
	low := strings.ToLower(s)
	for _, lit := range g.Literals {
		l := strings.ToLower(strings.TrimSpace(lit))
		if len(l) < 3 {
			continue
		}
		if containsWord(low, l) {
			return fmt.Errorf("leak check: %s names this host or one of its accounts", at)
		}
	}
	return nil
}

// versionLike accepts strings whose only dotted quads are version numbers
// such as "1.3.9.1" inside a CPE or a package version, which the IPv4
// pattern would otherwise catch. A version is preceded by a letter, a colon
// or "v", never by whitespace alone.
func versionLike(s string) bool {
	for _, loc := range ipv4Re.FindAllStringIndex(s, -1) {
		if loc[0] == 0 {
			return false
		}
		prev := s[loc[0]-1]
		if !(prev == ':' || prev == 'v' || prev == '-' || prev == '_') {
			return false
		}
	}
	return true
}

// hexDigestLike accepts a long hexadecimal digest or a time with colons,
// which the IPv6 pattern can catch.
func hexDigestLike(s string) bool {
	for _, m := range ipv6Re.FindAllString(s, -1) {
		if !strings.Contains(m, "::") && strings.Count(m, ":") <= 2 {
			continue
		}
		if timeLike.MatchString(m) {
			continue
		}
		return false
	}
	return true
}

var timeLike = regexp.MustCompile(`^\d{1,2}:\d{2}:\d{2}$`)

func containsWord(hay, word string) bool {
	for i := 0; ; {
		j := strings.Index(hay[i:], word)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !isWordByte(hay[j-1])
		end := j + len(word)
		after := end == len(hay) || !isWordByte(hay[end])
		if before && after {
			return true
		}
		i = j + 1
	}
}

func isWordByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}
