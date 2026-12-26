package syncer

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

const researcherStatsEvery = time.Hour

// syncResearcherStats refreshes the user's own standing (Signal, Impact,
// Reputation, Rank) on full polls, and at most once an hour on quick polls.
// Failures are logged at warning level and never mark the scope poll partial.
func (s *Syncer) syncResearcherStats(ctx context.Context, log *slog.Logger, rf platform.ResearcherStatsFetcher, platformName, mode string) {
	cur, curErr := s.store.ResearcherStats(ctx, platformName)
	if mode == ModeQuick {
		if curErr == nil && cur != nil && s.store.Now().Sub(cur.CapturedAt) < researcherStatsEvery {
			return
		}
	}
	if ku, ok := rf.(interface{ SetKnownUsername(string) }); ok && curErr == nil && cur != nil && cur.Username != "" {
		ku.SetKnownUsername(cur.Username)
	}
	if ch, ok := rf.(interface{ SetCapHandles([]string) }); ok {
		if hs, err := s.store.OpenHandles(ctx, platformName, 5); err == nil && len(hs) > 0 {
			ch.SetCapHandles(hs)
		}
	} else if ch, ok := rf.(interface{ SetCapHandle(string) }); ok {
		if h, err := s.store.OpenHandle(ctx, platformName); err == nil && h != "" {
			ch.SetCapHandle(h)
		}
	}
	if qh, ok := rf.(interface{ SetQuotaHandle(string) }); ok {
		h, err := s.store.SignalRequirementHandle(ctx, platformName)
		if err != nil || h == "" {
			h, err = s.store.OpenHandle(ctx, platformName)
		}
		if err == nil && h != "" {
			qh.SetQuotaHandle(h)
		}
	}
	rs, err := rf.FetchResearcherStats(ctx)
	if err != nil {
		if errors.Is(err, platform.ErrNoWebLogin) || errors.Is(err, weblogin.ErrWaiting) {
			return
		}
		if recordErr := s.store.RecordStandingFailure(ctx, platformName); recordErr != nil && ctx.Err() == nil {
			log.Warn("researcher status not saved", "err", recordErr)
		}
		log.Warn("researcher stats not read", "err", err)
		return
	}
	if err := s.store.SaveResearcherStats(ctx, platformName, rs); err != nil {
		log.Warn("researcher stats not saved", "err", err)
		return
	}
	// Never log personal numbers or username.
	log.Info("researcher stats updated")
}
