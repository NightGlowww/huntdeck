package web

import (
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

// The overview and editor use the same runs, even if a poll finishes as the
// page renders. A recent listing is not evidence that a credential works.
func (p *platformRow) setRuns(runs []store.Run, now time.Time) {
	for i := range runs {
		run := &runs[i]
		if run.Platform != p.Name {
			continue
		}
		switch run.Mode {
		case syncer.ModeQuick:
			p.LastQuick = run
			p.NextQuick = dueIn(run.StartedAt, p.Interval(run.Mode), now)
		case syncer.ModeFull:
			p.LastFull = run
			p.NextFull = dueIn(run.StartedAt, p.Interval(run.Mode), now)
		default:
			continue
		}
		if p.Latest == nil || run.StartedAt.After(p.Latest.StartedAt) || (run.StartedAt.Equal(p.Latest.StartedAt) && run.ID > p.Latest.ID) {
			p.Latest = run
		}
	}
}

// A working API token must not hide a failed or unverified website login.
func (p platformRow) ConnectionKey() string {
	if len(p.SignIn) == 0 {
		return "Not configured"
	}
	key := "Connected"
	for _, line := range p.SignIn {
		switch {
		case line.State == "failed":
			return "Verification failed"
		case line.State == "running":
			key = "Signing in…"
		case line.LabelKey == "public" && key == "Connected":
			key = "Public access"
		case line.State != "ok" && line.LabelKey != "public" && key != "Signing in…":
			key = line.LabelKey
		}
	}
	return key
}

// A successful quick sync does not clear a previous full-sync problem.
func (p platformRow) PreviousProblem() *store.Run {
	for _, r := range []*store.Run{p.LastQuick, p.LastFull} {
		if r != nil && r != p.Latest && (r.Status == store.RunFailed || r.Status == store.RunPartial) {
			return r
		}
	}
	return nil
}
