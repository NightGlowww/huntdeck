package syncer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/store"
)

type accountBeforeStats struct {
	*fake.Reporting
	profile, ready bool
	until          time.Time
	block          bool
}

func (p *accountBeforeStats) FetchResearcherStats(context.Context) (platform.ResearcherStats, error) {
	p.profile = true
	return platform.ResearcherStats{}, nil
}

func (p *accountBeforeStats) FetchProgramStats(ctx context.Context, _ []string, _ platform.StatsSaver) error {
	p.ready = p.Asks == 1 && p.profile
	p.until, _ = ctx.Deadline()
	if p.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return errors.New("fixture stats failure")
}

func TestAccountBeforeBulkStatistics(t *testing.T) {
	e := newEnv(t)
	e.seed()
	p := &accountBeforeStats{Reporting: &fake.Reporting{Platform: e.fake, Partial: true}}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	deadline, _ := ctx.Deadline()
	run, err := e.sync.Poll(ctx, p, Options{Mode: ModeFull, Trigger: "scheduled"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.ready {
		t.Error("personal data can be starved by bulk statistics")
	}
	if p.until.IsZero() || !p.until.Before(deadline) {
		t.Error("statistics have no separate deadline")
	}
	if run.Status != store.RunOK || run.StatsFailed == 0 || !strings.Contains(run.Error, "incomplete listing") || !strings.Contains(run.Error, "fixture stats failure") {
		t.Error("a secondary failure hid another result or changed the listing status")
	}
}

func TestSlowStatisticsLeaveTimeToFinish(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.poll(ModeQuick, 0)
	p := &accountBeforeStats{Reporting: &fake.Reporting{Platform: e.fake}, block: true}
	ids, err := e.store.ProgramIDs(t.Context(), e.fake.Name())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, missing, err := e.sync.syncStats(ctx, e.sync.log, p, e.fake.Name(), 0, ids)
	if ctx.Err() != nil || missing == 0 || err == nil || !strings.Contains(err.Error(), "time budget") {
		t.Errorf("statistics exhausted the parent deadline or hid missed rows: missing=%d, err=%v, parent=%v", missing, err, ctx.Err())
	}
}
