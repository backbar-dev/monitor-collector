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
	// Literals are this host's own identifiers: hostname, FQDN, its own
	// addresses, the machine ID and human account names. Matching
	// is case-insensitive; a name matches only as a whole word.
	Literals []string
	// namesOnly leaves out every rule but the literals.
	namesOnly bool
}

var (
	ipv4Re = regexp.MustCompile(`(?:^|[^0-9])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?:[^0-9]|$)`)
	// An IPv6 address with at least three groups, or a compressed one.
	ipv6Re = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|(?i)\b[0-9a-f]{1,4}::(?:[0-9a-f]{1,4}:?){1,6}\b`)
	// A prefix that ends in "::", such as 2001:db8::/32. It needs two groups,
	// or one with a digit, so that a name such as "add::" is not one.
	ipv6PrefixRe = regexp.MustCompile(`(?i)(?:^|[^0-9a-z:])(?:(?:[0-9a-f]{1,4}:){2,7}:|(?:[0-9][0-9a-f]{0,3}|[a-f][0-9a-f]{0,2}[0-9]|[a-f][0-9][0-9a-f]{1,2}|[a-f]{2}[0-9][0-9a-f])::)(?:[^0-9a-z:]|$)`)
	// An absolute path into the host's filesystem.
	pathRe = regexp.MustCompile(`(?:^|[\s"'(=:])/(?:etc|var|home|root|opt|usr|run|tmp|proc|sys|srv|mnt|boot|dev|lib|snap)(?:/|\b)`)
	// Anything shaped like a credential.
	secretRe = regexp.MustCompile(`(?i)(?:password|passwd|secret|token|api[_-]?key|private key|BEGIN [A-Z ]*KEY)\s*[:=]|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{20,}|eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}`)
	// The user or password of a URL, and a bearer token.
	// A password may hold a "/", so after "user:" one counts.
	userinfoRe = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://(?:[^/\s@]+|[^/\s@:]*:[^\s@]+)@`)
	// An Authorization header, and Basic's encoded credentials by themselves.
	authRe   = regexp.MustCompile(`(?i)\bauthorization["']?\s*[:=]\s*["']?[a-z][a-z0-9-]*\s+\S|\bbasic\s+[a-z0-9+/]{6,}={1,2}(?:[^=]|$)`)
	bearerRe = regexp.MustCompile(`(?i)\bbearer\s+(?:[A-Za-z0-9._~+/=-]{16,}|[A-Za-z._~+/=-]*[0-9][A-Za-z0-9._~+/=-]*)`)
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
// of it is a version in Debian's format; "fixed" may list several, with
// commas between them. No other field has this exemption.
// The server's own addresses are refused there too, because they are among
// the literals (collect.guard).
var versionKeys = map[string]bool{"tag": true, "version": true, "from": true, "to": true, "installed": true, "fixed": true}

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

// Names is Check for a suite's catalogue: only this server's own names and
// addresses count. The texts come with a public release and explain paths,
// password rules and the names of SSH methods, so the shapes that Check looks
// for are in them on purpose, and the same on every server. For the same reason
// a name that is an ordinary word does not count, such as an account called web
// or backup: the text has that word whether the server has the account or not.
func (g Guard) Names(encoded []byte) error {
	var v any
	if err := json.Unmarshal(encoded, &v); err != nil {
		return fmt.Errorf("leak check: not JSON: %w", err)
	}
	var own []string
	for _, l := range g.Literals {
		if !wordRe.MatchString(strings.TrimSpace(l)) {
			own = append(own, l)
		}
	}
	return Guard{Literals: own, namesOnly: true}.walk(v, "$", "")
}

// wordRe is a name of letters alone.
var wordRe = regexp.MustCompile(`^[A-Za-z]+$`)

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

// instanceRe is the unit of one instance of a systemd template, such as
// getty@tty1.service, which has the shape of an email address. An instance
// with a dot in it may be another machine's name, and stays refused.
var instanceRe = regexp.MustCompile(`^[A-Za-z0-9_:.-]+@[A-Za-z0-9_-]+\.(?:service|timer|mount|socket|slice|scope|path|swap|target|device|automount)$`)

func versions(key, s string) bool {
	if key != "fixed" {
		return debVersionRe.MatchString(s)
	}
	for _, v := range strings.Split(s, ",") {
		if !debVersionRe.MatchString(strings.TrimSpace(v)) {
			return false
		}
	}
	return true
}

func (g Guard) str(s, at, key string) error {
	if g.namesOnly {
		return g.literal(s, at)
	}
	if ipv4Re.MatchString(s) && !(versionKeys[key] && versions(key, s)) &&
		!(key == "section" && sectionRe.MatchString(s)) {
		return fmt.Errorf("leak check: %s holds an IPv4 address", at)
	}
	if ipv6Re.MatchString(s) && !hexDigestLike(s) || ipv6PrefixRe.MatchString(s) {
		return fmt.Errorf("leak check: %s holds an IPv6 address", at)
	}
	if !titleKeys[key] && pathRe.MatchString(s) {
		return fmt.Errorf("leak check: %s holds a filesystem path", at)
	}
	if secretRe.MatchString(s) || userinfoRe.MatchString(s) || bearerRe.MatchString(s) || authRe.MatchString(s) {
		return fmt.Errorf("leak check: %s looks like a credential", at)
	}
	if emailRe.MatchString(s) && !((key == "unit" || key == "title") && instanceRe.MatchString(s)) {
		return fmt.Errorf("leak check: %s holds an email address", at)
	}
	return g.literal(s, at)
}

func (g Guard) literal(s, at string) error {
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
