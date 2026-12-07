package sources

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

// MaxOutbound bounds the outside services published for one app.
const MaxOutbound = 20

// MaxHostLen is the longest outside host published. DNS allows 253; a
// longer name than this is more likely a payload than a service.
const MaxHostLen = 120

var (
	// A lower-case DNS name of at least two labels whose last label has a
	// letter, so an address can never pass as a host.
	hostRe     = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$`)
	dataClass  = map[string]bool{"none": true, "personal": true, "health": true}
	declRefuse = "The app's declaration is not in the expected format, so none of it is published."
)

// declaration is the part of the kit's declaration (schema 1) the collector
// reads. Lists that may name groups or paths are decoded only to be counted.
type declaration struct {
	Schema    int               `json:"schema"`
	Name      string            `json:"name"`
	DataClass string            `json:"data_class"`
	Outbound  []string          `json:"outbound"`
	SMTP      string            `json:"smtp"`
	Roles     []json.RawMessage `json:"roles"`
	CardRoles []json.RawMessage `json:"card_roles"`
	Members   []json.RawMessage `json:"members"`
	Public    []json.RawMessage `json:"public"`
	Webhooks  []json.RawMessage `json:"webhooks"`
}

// ParseDeclaration turns an image's declaration label into its public,
// allowlisted form. An absent label is "not declared"; a label that breaks
// any rule is "refused" and publishes nothing else.
func ParseDeclaration(raw string, tooLarge bool, app string) snapshot.Declaration {
	refused := snapshot.Declaration{Status: snapshot.Refused, Reason: declRefuse, Outbound: nil}
	if tooLarge {
		return refused
	}
	if strings.TrimSpace(raw) == "" {
		return snapshot.Declaration{Status: snapshot.NotDeclared,
			Reason: "The app's image carries no declaration."}
	}
	if duplicateKeys([]byte(raw)) {
		return refused
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	var d declaration
	if err := dec.Decode(&d); err != nil || dec.More() {
		return refused
	}
	if d.Schema != 1 || d.Name != app || !dataClass[d.DataClass] || len(d.Outbound) > MaxOutbound {
		return refused
	}
	out := []string{}
	for _, h := range d.Outbound {
		if len(h) > MaxHostLen || !hostRe.MatchString(h) {
			return refused
		}
		out = append(out, h)
	}
	return snapshot.Declaration{
		Status: snapshot.Declared, Schema: 1, DataClass: d.DataClass, Outbound: out,
		SMTP: snapshot.B(d.SMTP != ""), Roles: snapshot.I(len(d.Roles) + len(d.CardRoles)),
		MemberGroups: snapshot.I(len(d.Members)), PublicPaths: snapshot.I(len(d.Public)),
		Webhooks: snapshot.I(len(d.Webhooks)),
	}
}

// duplicateKeys reports whether any JSON object in data repeats a key.
// Readers differ on which copy of a repeated key they keep, so a label with
// one is refused rather than published as what one reader took it to mean.
func duplicateKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		obj  bool
		keys map[string]bool
		key  bool // the next token in an object is a key
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				if top != nil && top.obj {
					top.key = true
				}
				stack = append(stack, &frame{obj: true, keys: map[string]bool{}, key: true})
			case '[':
				if top != nil && top.obj {
					top.key = true
				}
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		case string:
			if top != nil && top.obj && top.key {
				if top.keys[t] {
					return true
				}
				top.keys[t] = true
				top.key = false
				continue
			}
		}
		if top != nil && top.obj {
			top.key = true
		}
	}
}
