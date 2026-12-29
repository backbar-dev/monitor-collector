package details

import (
	"errors"
	"io/fs"
	"time"

	"github.com/backbar-dev/monitor-collector/internal/host"
	"github.com/backbar-dev/monitor-collector/internal/snapshot"
)

// healthRecord is the part of status.json that says what Docker answered
// about the running containers.
type healthRecord struct {
	// Containers is null when Docker did not answer.
	Containers *[]struct {
		ID      string `json:"id"`
		Started string `json:"started"`
		// Health is Docker's word, or "none" without a health check.
		Health string `json:"health"`
		// Identity is the mode in the health check's identity line, and
		// IdentityAt when that check ended.
		Identity   string `json:"identity"`
		IdentityAt string `json:"identity_at"`
	} `json:"containers"`
	// ContainersAt is when Docker was asked, and Every the seconds between
	// two readings.
	ContainersAt int64 `json:"containers_at"`
	Every        int64 `json:"every"`
}

// Health is what is known of one container's health. Without a value the
// reason says why.
type Health struct {
	Status, At, Reason                   string
	Identity, IdentityAt, IdentityReason string
}

// HealthReader returns the health of a container, from Machine's record.
// Docker's own files cannot say it: Docker keeps the results in memory.
func (s Source) HealthReader() func(host.Container) Health {
	var rec statusRecord
	_, err := s.readRecord(statusFile, &rec)
	at := time.Unix(rec.ContainersAt, 0).UTC()
	every := time.Duration(rec.Every) * time.Second
	why := ""
	switch {
	case errors.Is(err, fs.ErrNotExist):
		why = "The server has not recorded this yet."
	case err != nil:
		why = "The server's own record of this could not be read."
	case rec.Containers == nil:
		why = "Docker did not answer when the server asked."
	case every < time.Minute || every > 24*time.Hour || at.After(s.Now.Add(time.Minute)):
		why = "The server's own record of this could not be read."
	// One reading may be missed; the job itself takes a while too.
	case s.Now.Sub(at) > 2*every+5*time.Minute:
		why = "The server's last reading is too old."
	}
	return func(c host.Container) Health {
		none := func(why string) Health { return Health{Reason: why, IdentityReason: why} }
		if !c.Running {
			return none("The container is not running.")
		}
		if why != "" {
			return none(why)
		}
		for _, r := range *rec.Containers {
			if r.ID != c.ID || !sameTime(r.Started, c.StartedAt) {
				continue
			}
			h := Health{Status: r.Health, At: at.Format(time.RFC3339)}
			switch r.Health {
			case "healthy", "unhealthy", "starting":
			case "none":
				return none("The container has no health check.")
			default:
				return none("The server's own record of this could not be read.")
			}
			end, err := time.Parse(time.RFC3339Nano, r.IdentityAt)
			switch {
			case r.Identity == "" && r.Health == "starting":
				h.IdentityReason = "The app's first health check has not finished yet."
			case r.Identity != "off" && r.Identity != "warn" && r.Identity != "enforce":
				h.IdentityReason = "The app does not report this."
			case err != nil || end.Year() < 2000 || end.After(at.Add(time.Minute)):
				h.IdentityReason = "The app's report has no usable time."
			case s.Now.Sub(end) > IdentityFreshFor:
				h.IdentityReason = "The app's last report is too old."
			default:
				h.Identity, h.IdentityAt = r.Identity, end.UTC().Format(time.RFC3339)
			}
			return h
		}
		return none("There has been no reading since this container started.")
	}
}

// IdentityFreshFor is how old the health check that named the mode may be:
// it may have stopped running.
const IdentityFreshFor = 15 * time.Minute

func sameTime(a, b string) bool {
	x, err := time.Parse(time.RFC3339Nano, a)
	y, err2 := time.Parse(time.RFC3339Nano, b)
	return err == nil && err2 == nil && x.Equal(y)
}

// Text is a value that may be unknown.
func Text(v string) *string {
	if v == "" {
		return nil
	}
	return snapshot.S(v)
}
