package details

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/snapshot"
	"github.com/backbar-dev/monitor-collector/internal/sources"
	"github.com/backbar-dev/monitor-collector/internal/sources/bounded"
	"github.com/backbar-dev/monitor-collector/internal/timeline"
)

type statusRecord struct {
	Timers []struct {
		Timer string `json:"timer"`
		Unit  string `json:"unit"`
		Last  int64  `json:"last"`
		Next  int64  `json:"next"`
		// How systemd says the job's last run ended, from Machine's next
		// release on. The job's own record says more, and comes first.
		Started  int64  `json:"started"`
		Finished int64  `json:"finished"`
		Success  int64  `json:"success"`
		Result   string `json:"result"`
	} `json:"timers"`
	// Failed is null when systemd could not be asked.
	Failed *[]string `json:"failed"`
	Bans   *struct {
		Now   int `json:"now"`
		Total int `json:"total"`
	} `json:"bans"`
	// Access is what fail2ban logged on the last whole UTC day.
	Access *struct {
		Start       int64   `json:"start"`
		SSHBans     []int64 `json:"ssh_bans"`
		SSHFailures int64   `json:"ssh_failures"`
	} `json:"access"`
	healthRecord
}

const statusFile = "status.json"

// ubuntuJobs are the ordinary words for the jobs that Ubuntu itself installs.
var ubuntuJobs = map[string]string{
	"apt-daily.service":              "Ask Ubuntu which updates exist",
	"dpkg-db-backup.service":         "Copy the package database",
	"e2scrub_all.service":            "Check the disks' file systems",
	"fstrim.service":                 "Tell the disk which space is free",
	"fwupd-refresh.service":          "Ask which firmware updates exist",
	"logrotate.service":              "Rotate the logs and delete the oldest",
	"man-db.service":                 "Rebuild the index of the manual",
	"sysstat-collect.service":        "Record how busy the server is",
	"sysstat-summary.service":        "Summarise how busy the server was",
	"systemd-tmpfiles-clean.service": "Delete old temporary files",
	"update-notifier-motd.service":   "Prepare the sign-in message about updates",
	"xfs_scrub_all.service":          "Check the disks' file systems",
}

func (s Source) unitName(u string) (string, bool) {
	return u, unitRe.MatchString(u) && s.Guard.Text("unit", u)
}

// unitTitle is the ordinary words for a unit, and whether it is Backbar's.
func unitTitle(unit string) (string, bool) {
	if t, ok := sources.JobTitles[strings.TrimSuffix(unit, ".service")]; ok {
		return t, true
	}
	if t, ok := ubuntuJobs[unit]; ok {
		return t, false
	}
	return unit, false
}

// JobsKey changes when jobs.json would. The jobs' own records change with
// every run of the collector, so only the status record counts.
func (s Source) JobsKey() string { return Fingerprint(s.record(statusFile)) }

// Jobs is what the server does on a schedule, and what has failed.
func (s Source) Jobs() snapshot.Scheduled {
	d := snapshot.Scheduled{Head: snapshot.NewHead(snapshot.KindJobs, s.stamp(), "systemd and the server's job records"),
		Jobs: []snapshot.Job{}, FailedUnits: []snapshot.FailedUnit{}}
	var rec statusRecord
	at, err := s.readRecord(statusFile, &rec)
	if err != nil {
		d.Status, d.Reason = statusGap(err)
		return d
	}
	d.MeasuredAt = at.Format(time.RFC3339)
	left, rows := 0, map[string]int{}
	for _, t := range rec.Timers {
		unit, ok := s.unitName(t.Unit)
		if !ok || len(d.Jobs) >= 200 {
			left++
			continue
		}
		// Two timers may start one job. It runs next when the first is due.
		if i, ok := rows[unit]; ok {
			if n := s.unix(t.Next); n != nil && (d.Jobs[i].NextRun == nil || *n < *d.Jobs[i].NextRun) {
				d.Jobs[i].NextRun = n
			}
			continue
		}
		j := snapshot.Job{Unit: unit, LastRun: s.unix(t.Last), NextRun: s.unix(t.Next), LastResult: "not recorded"}
		j.Title, j.Platform = unitTitle(unit)
		if t.Started > 0 && t.Result != "" {
			s.ended(&j, t.Started, t.Finished, t.Success, t.Result)
		}
		s.jobResult(&j)
		rows[unit] = len(d.Jobs)
		d.Jobs = append(d.Jobs, j)
	}
	if left > 0 {
		d.Miss("jobs", fmt.Sprintf("%d jobs were left out, because their names cannot be shown.", left))
	}
	sort.SliceStable(d.Jobs, func(a, b int) bool {
		if d.Jobs[a].Platform != d.Jobs[b].Platform {
			return d.Jobs[a].Platform
		}
		return d.Jobs[a].Unit < d.Jobs[b].Unit
	})
	if rec.Failed == nil {
		d.FailedUnits = nil
		d.Miss("failed_units", "systemd could not be asked which services have failed.")
	} else {
		for i, u := range *rec.Failed {
			if i >= 100 {
				break
			}
			f := snapshot.FailedUnit{Unit: "another unit", Title: "A service whose name is not shown"}
			if name, ok := s.unitName(u); ok {
				f.Unit = name
				f.Title, _ = unitTitle(name)
			}
			d.FailedUnits = append(d.FailedUnits, f)
		}
	}
	return d
}

func statusGap(err error) (string, string) {
	if errors.Is(err, fs.ErrNotExist) {
		return snapshot.NotMeasured, "The server has not recorded this yet."
	}
	return snapshot.Unavailable, "The server's own record of this could not be read."
}

// jobResult adds what Machine recorded of the job's last run.
func (s Source) jobResult(j *snapshot.Job) {
	if s.JobResults == "" {
		return
	}
	data, err := bounded.ReadFile(filepath.Join(s.JobResults, j.Unit+".json"), timeline.MaxJobBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var r struct {
		Unit        string `json:"unit"`
		LastAttempt int64  `json:"last_attempt"`
		Finished    int64  `json:"finished"`
		LastSuccess int64  `json:"last_success"`
		Result      string `json:"result"`
	}
	if err != nil || json.Unmarshal(data, &r) != nil || r.Unit != j.Unit || r.LastAttempt <= 0 {
		j.Reason = snapshot.S("The server's record of this job could not be read.")
		return
	}
	s.ended(j, r.LastAttempt, r.Finished, r.LastSuccess, r.Result)
}

func (s Source) ended(j *snapshot.Job, started, finished, success int64, result string) {
	j.LastRun, j.LastFinished, j.LastSuccess = s.unix(started), s.unix(finished), s.unix(success)
	switch {
	case result == "success":
		j.LastResult = "succeeded"
	case timeline.Skipped(result):
		j.LastResult, j.Reason = "skipped", snapshot.S(timeline.JobReason(result))
	default:
		j.LastResult, j.Reason = "failed", snapshot.S(timeline.JobReason(result))
	}
}

// Due is when each scheduled service runs next, as Unix seconds. ok is false
// when the server has no record of its timers.
func (s Source) Due() (next map[string]int64, ok bool) {
	var rec statusRecord
	if _, err := s.readRecord(statusFile, &rec); err != nil {
		return nil, false
	}
	next = map[string]int64{}
	for _, t := range rec.Timers {
		next[t.Unit] = t.Next
	}
	return next, true
}

// LastFailed reports whether the last run of a job failed.
func (s Source) LastFailed(unit string) bool {
	j := snapshot.Job{Unit: unit}
	s.jobResult(&j)
	return j.LastResult == "failed"
}

// Live are the summary's figures from the status record: failed units, and
// addresses that fail2ban keeps out.
func (s Source) Live() (failed, bannedNow, bannedTotal snapshot.Metric) {
	var rec statusRecord
	at, err := s.readRecord(statusFile, &rec)
	stamp := at.Format(time.RFC3339)
	const total = "addresses since fail2ban started"
	if err != nil {
		st, why := statusGap(err)
		return snapshot.Gap(st, "units", "systemd", why), snapshot.Gap(st, "addresses", "fail2ban", why), snapshot.Gap(st, total, "fail2ban", why)
	}
	failed = snapshot.Gap(snapshot.Unavailable, "units", "systemd", "systemd could not be asked which services have failed.")
	if rec.Failed != nil {
		failed = snapshot.Measure(float64(len(*rec.Failed)), "units", "systemd", stamp)
	}
	if b := rec.Bans; b != nil && b.Now >= 0 && b.Total >= 0 {
		return failed, snapshot.Measure(float64(b.Now), "addresses", "fail2ban", stamp), snapshot.Measure(float64(b.Total), total, "fail2ban", stamp)
	}
	const why = "fail2ban did not answer."
	return failed, snapshot.Gap(snapshot.Unavailable, "addresses", "fail2ban", why), snapshot.Gap(snapshot.Unavailable, total, "fail2ban", why)
}

// AccessDaily is the evidence record of what fail2ban did for SSH on the last
// whole UTC day, or none when the server has not counted that day. It holds
// counts only. A source that the server does not count has no measure.
func (s Source) AccessDaily() []sources.Record {
	var rec statusRecord
	if _, err := s.readRecord(statusFile, &rec); err != nil || rec.Access == nil {
		return nil
	}
	a := rec.Access
	end := time.Unix(a.Start, 0).UTC().Add(24 * time.Hour)
	if a.Start <= 0 || a.Start%86400 != 0 || end.After(s.Now) || s.Now.Sub(end) > 48*time.Hour || len(a.SSHBans) != 6 || a.SSHFailures < 0 {
		return nil
	}
	unit, limit := "events", 48*60*60
	measure := func(name, label string, n int64) sources.Measure {
		v := float64(n)
		return sources.Measure{Name: name, Label: label, Unit: &unit, Value: &v, Status: snapshot.Measured}
	}
	total := int64(0)
	var bins []sources.Measure
	for i, n := range a.SSHBans {
		if n < 0 {
			return nil
		}
		total += n
		bins = append(bins, measure(fmt.Sprintf("ssh_bans_%02d", i*4), fmt.Sprintf("SSH bans from %02d:00 to %02d:00 UTC", i*4, i*4+4), n))
	}
	return []sources.Record{{
		Schema: sources.EvidenceSchema, ID: "access-daily", Subject: "SSH bans and failed sign-ins on one UTC day",
		Source: &sources.Source{Kind: "host", Name: "fail2ban"}, ObservedAt: snapshot.S(end.Format(time.RFC3339)),
		Scope:   &sources.Scope{Kind: "host", Name: "server", Environment: "production"},
		Release: &sources.Release{Component: "Backbar Machine"}, Outcome: "pass",
		Method:    "The server counts the bans and the failed sign-ins in fail2ban's log for the day that ended at this time. A pass says that the count is complete.",
		Freshness: &sources.Freshness{LimitSeconds: &limit},
		Evidence:  []sources.Link{{Label: "fail2ban's log", Withheld: "The log holds addresses, so it stays on the server."}},
		Measures: append([]sources.Measure{measure("ssh_bans", "SSH bans", total),
			measure("ssh_failures", "Failed SSH sign-ins", a.SSHFailures)}, bins...),
	}}
}
