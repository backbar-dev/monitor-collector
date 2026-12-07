package collect

// Reviewer tests for round 2, section 2: the interventions ledger. IDs are
// a keyed hash (HMAC under a per-host key in the private state) of the
// line's time, kind and raw bytes, so rotation, truncation and reordering
// never list one intervention twice, and an ID cannot be brute-forced back
// to the person named in the line. A ledger over 4 MiB is read from its
// last 4 MiB, from the first full line.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A second kind from Machine's vps-intervention list.
var rvSecondInterventionKind = "site-play"

const rvLedgerTailReason = "Entries older than the last 4 MiB of the ledger were not read."

// rvInterventionIDs maps each published intervention's time to its IDs.
func rvInterventionIDs(t *testing.T, out string) map[string][]string {
	t.Helper()
	ids := map[string][]string{}
	for _, e := range rvEvents(t, out, "intervention") {
		ids[rvStr(e["at"])] = append(ids[rvStr(e["at"])], rvStr(e["id"]))
	}
	return ids
}

func rvCountIDs(ids map[string][]string) int {
	n := 0
	for _, l := range ids {
		n += len(l)
	}
	return n
}

func TestReviewerInterventionIDsStable(t *testing.T) {
	cfg := fixtureConfig(t)
	dir := t.TempDir()
	ledger := filepath.Join(dir, "interventions.jsonl")
	cfg.Sources.Interventions = ledger
	now := rvDay.Add(12 * time.Hour)
	boot := "9f2c4e6a8b0d1f3e5a7c9e1b3d5f7a9c"
	at := func(h int) time.Time { return now.Add(-time.Duration(h) * time.Hour) }
	l1 := rvInterventionLine(at(5), rvKnownInterventionKind, "Harriet Okonkwo", "Deployed by hand", boot)
	l2 := rvInterventionLine(at(4), rvSecondInterventionKind, "Prudence Yarrow", "Ran the site play", boot)
	l3 := rvInterventionLine(at(3), rvKnownInterventionKind, "Zebedee Quartermain", "Deployed again", boot)
	l4 := rvInterventionLine(at(2), rvKnownInterventionKind, "Harriet Okonkwo", "After rotation", boot)
	l5 := rvInterventionLine(at(1), rvSecondInterventionKind, "Harriet Okonkwo", "After truncation", boot)
	// Same time and kind as l1, but a different line: a different intervention.
	l6 := rvInterventionLine(at(5), rvKnownInterventionKind, "Prudence Yarrow", "Deployed by hand too", boot)
	write := func(lines ...string) {
		t.Helper()
		if err := os.WriteFile(ledger, []byte(strings.Join(lines, "\n")+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	step := 0
	runAt := func() map[string][]string {
		t.Helper()
		step++
		return rvInterventionIDs(t, rvRun(t, cfg, now.Add(time.Duration(step)*30*time.Second)))
	}
	same := func(what string, before, after map[string][]string, wantCount int) {
		t.Helper()
		if rvCountIDs(after) != wantCount {
			t.Errorf("%s: %d interventions listed, want %d: %v", what, rvCountIDs(after), wantCount, after)
		}
		for ts, ids := range before {
			for _, id := range ids {
				found := false
				for _, x := range after[ts] {
					found = found || x == id
				}
				if !found {
					t.Errorf("%s: the intervention at %s lost its ID %s (now %v)", what, ts, id, after[ts])
				}
			}
		}
	}

	write(l1, l2, l3)
	first := runAt()
	if rvCountIDs(first) != 3 {
		t.Fatalf("first run: %v", first)
	}
	same("a second run", first, runAt(), 3)
	write(l3, l1, l2)
	same("reordered", first, runAt(), 3)
	os.Rename(ledger, ledger+".1")
	write(l4)
	rotated := runAt()
	same("renamed and replaced", first, rotated, 4)
	os.Truncate(ledger, 0)
	runAt()
	write(l4, l5)
	truncated := runAt()
	same("truncated and refilled", rotated, truncated, 5)
	write(l4, l5, l1, l2, l3) // the old lines come back, as from a restored backup
	same("old lines again", truncated, runAt(), 5)
	write(l4, l5, l1, l2, l3, l6)
	final := runAt()
	same("a distinct line at the same time", truncated, final, 6)
	if ids := final[at(5).Format(time.RFC3339)]; len(ids) != 2 || ids[0] == ids[1] {
		t.Errorf("two interventions at one time with one kind: %v", ids)
	}
	out := filepath.Join(cfg.OutDir, "current")
	rvNoNeedles(t, out, "published", []string{"Okonkwo", "Yarrow", "Quartermain", "Deployed", "rotation", boot[:12]})
}

func TestReviewerInterventionIDsAreKeyed(t *testing.T) {
	now := rvDay.Add(12 * time.Hour)
	when := now.Add(-time.Hour)
	line := rvInterventionLine(when, rvKnownInterventionKind, "Harriet Okonkwo", "Deployed by hand", "9f2c")
	ids := map[string]bool{}
	var states []string
	for i := 0; i < 2; i++ {
		cfg := fixtureConfig(t)
		ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
		os.WriteFile(ledger, []byte(line+"\n"), 0o640)
		cfg.Sources.Interventions = ledger
		out := rvRun(t, cfg, now)
		evs := rvEvents(t, out, "intervention")
		if len(evs) != 1 {
			t.Fatalf("want one intervention, have %v", evs)
		}
		ids[rvStr(evs[0]["id"])] = true
		states = append(states, cfg.StateDir)
	}
	// Two hosts with their own keys give the same line different IDs.
	if len(ids) != 2 {
		t.Errorf("two hosts gave one line the same ID %v; the ID is not keyed per host", ids)
	}
	// No unkeyed hash of what the line holds gives the published ID.
	ts := when.UTC().Format(time.RFC3339)
	unix := itoa(int(when.Unix()))
	parts := [][]string{
		{line}, {line + "\n"}, {ts, rvKnownInterventionKind}, {ts, rvKnownInterventionKind, line},
		{"intervention", ts, rvKnownInterventionKind, line}, {"intervention", "1", ts, rvKnownInterventionKind},
		{unix, rvKnownInterventionKind, line}, {ts, rvKnownInterventionKind, "Harriet Okonkwo"},
	}
	for _, p := range parts {
		for _, sep := range []string{"", "\x1f", "|", "\n", " ", ":"} {
			sum := sha256.Sum256([]byte(strings.Join(p, sep)))
			for _, cut := range []int{8, 16, 32} {
				cand := "e-" + hex.EncodeToString(sum[:])[:cut]
				if ids[cand] {
					t.Errorf("the ID %s is an unkeyed hash of %q", cand, p)
				}
			}
		}
	}
	// The key is private: nothing in the state is readable by others.
	for _, dir := range states {
		filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s has mode %v", filepath.Base(p), info.Mode().Perm())
			}
			return nil
		})
	}
}

// rvBigLedger builds a ledger over 4 MiB whose last 4 MiB starts at the
// first byte of an injected intervention line. With midLine, the byte before
// the cut is not a newline, so that line is partial and must be discarded;
// otherwise it is a full line and must be read.
func rvBigLedger(t *testing.T, path string, now time.Time, midLine bool) (old, injected, tail1, tail2 time.Time) {
	t.Helper()
	old, injected = now.Add(-10*time.Hour), now.Add(-3*time.Hour)
	tail1, tail2 = now.Add(-2*time.Hour), now.Add(-time.Hour)
	inj := rvInterventionLine(injected, rvKnownInterventionKind, "Injected Person", "x", "x") + "\n"
	end := rvInterventionLine(tail1, rvKnownInterventionKind, "Tail Person", "x", "x") + "\n" +
		rvInterventionLine(tail2, rvSecondInterventionKind, "Tail Person", "x", "x") + "\n"
	// Filler between the injected line and the tail, so that the injected
	// line starts exactly 4 MiB before the end.
	fill := (4 << 20) - len(inj) - len(end)
	var filler strings.Builder
	for fill > 0 {
		n := min(1000, fill)
		filler.WriteString(strings.Repeat("f", n-1) + "\n")
		fill -= n
	}
	var b strings.Builder
	b.WriteString(rvInterventionLine(old, rvKnownInterventionKind, "Old Person", "x", "x") + "\n")
	b.WriteString(strings.Repeat(strings.Repeat("o", 999)+"\n", 600))
	if midLine {
		b.WriteString(`{"junk":"`) // the injected line is the tail of this one
	}
	b.WriteString(inj)
	b.WriteString(filler.String())
	b.WriteString(end)
	data := b.String()
	if !strings.HasPrefix(data[len(data)-(4<<20):], inj) {
		t.Fatalf("the fixture's cut is not at the injected line")
	}
	if err := os.WriteFile(path, []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
	return
}

func TestReviewerLedgerOverLimitReadsTail(t *testing.T) {
	for _, midLine := range []bool{true, false} {
		name := map[bool]string{true: "cut mid-line", false: "cut at a line start"}[midLine]
		t.Run(name, func(t *testing.T) {
			cfg := fixtureConfig(t)
			ledger := filepath.Join(t.TempDir(), "interventions.jsonl")
			cfg.Sources.Interventions = ledger
			now := rvDay.Add(12 * time.Hour)
			old, injected, tail1, tail2 := rvBigLedger(t, ledger, now, midLine)
			out := rvRun(t, cfg, now)
			src := rvSource(t, out, "interventions")
			if src["status"] != "collected" || src["reason"] != rvLedgerTailReason {
				t.Errorf("a ledger over 4 MiB: %v", src)
			}
			got := map[string]bool{}
			for _, e := range rvEvents(t, out, "intervention") {
				got[rvStr(e["at"])] = true
			}
			f := func(x time.Time) string { return x.UTC().Format(time.RFC3339) }
			if !got[f(tail1)] || !got[f(tail2)] {
				t.Errorf("the last lines of the ledger are not listed: %v", got)
			}
			if got[f(old)] {
				t.Errorf("a line before the last 4 MiB was read")
			}
			if midLine && got[f(injected)] {
				t.Errorf("the partial first line after the cut was read as a line")
			}
			if !midLine && !got[f(injected)] {
				t.Errorf("the first full line after the cut was discarded")
			}
			if len(got) > 3 {
				t.Errorf("unexpected interventions: %v", got)
			}
			rvNoNeedles(t, out, "published", []string{"Injected Person", "Tail Person", "Old Person"})
		})
	}
}
