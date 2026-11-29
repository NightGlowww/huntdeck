package main

import (
	"context"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/store"
)

// doctorRankings reports availability and coverage, never a validation verdict
// inferred from a raw snapshot count. It performs database reads only.
func doctorRankings(ctx context.Context, s *store.Store, ok, warn func(string, ...any)) {
	settings, settingsErr := s.Settings(ctx, huntscore.PresetSetting)
	models := store.RankingModels{HuntScore: huntscore.ModelVersion, HuntQueue: huntqueue.ModelVersion, Preset: huntscore.FindPreset(settings[huntscore.PresetSetting]).Key}
	if evidence, err := s.RankingEvaluationStatus(ctx, s.Now(), store.DefaultEvaluationHorizon, models); err != nil || settingsErr != nil {
		warn("ranking evidence could not be read; no validation claim can be made")
	} else {
		ok("queue history: %d days, %d mature compatible windows, %d legacy days; ranking is not validated by snapshot counts", evidence.QueueDays, evidence.MatureCuts, evidence.LegacyDays)
	}
	if n, _, err := s.HuntQueueCount(ctx, store.QueueFilter{}); err == nil {
		computed, buildErr := s.HuntQueueBuiltAt(ctx)
		if buildErr != nil {
			warn("the queue build time could not be read")
			return
		}
		switch {
		case computed.IsZero():
			warn("the queue has never been built")
		case time.Since(computed) > 2*time.Hour:
			warn("the queue was rebuilt %s ago (%d targets): is the server running?", humanDuration(time.Since(computed)), n)
		default:
			dropped, dropErr := s.QueueDropped(ctx)
			coverage, coverageErr := s.HuntQueueCoverage(ctx)
			switch {
			case coverageErr == nil && coverage.Known:
				ok("queue: %d targets, rebuilt %s ago, %d evaluated across %d programs; %d below floor, %d outside retained head", n, humanDuration(time.Since(computed)), coverage.Candidates, coverage.CandidatePrograms, coverage.BelowFloor, coverage.Truncated)
			case dropErr != nil:
				ok("queue: %d targets, rebuilt %s ago (the left-out count could not be read)", n, humanDuration(time.Since(computed)))
			case dropped > 0:
				ok("queue: %d targets, rebuilt %s ago, %d left out under the floor", n, humanDuration(time.Since(computed)), dropped)
			default:
				ok("queue: %d targets, rebuilt %s ago; no recorded floor exclusions, candidate coverage unknown", n, humanDuration(time.Since(computed)))
			}
		}
	}
}
