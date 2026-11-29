package web

import (
	"context"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/huntscore"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Evaluation changes on a database write or when another UTC outcome window
// finishes. Keep it out of the hot row-rendering path without freezing maturity.
func (s *server) rankingEvidence(ctx context.Context, now time.Time) (store.RankingEvaluation, error) {
	settings, err := s.Store.Settings(ctx, huntscore.PresetSetting)
	if err != nil {
		return store.RankingEvaluation{}, err
	}
	models := store.RankingModels{HuntScore: huntscore.ModelVersion, HuntQueue: huntqueue.ModelVersion, Preset: huntscore.FindPreset(settings[huntscore.PresetSetting]).Key}
	key := "ranking-evidence:" + models.HuntScore + ":" + models.HuntQueue + ":" + models.Preset + ":" + now.UTC().Format(time.DateOnly)
	return store.Memo(ctx, s.Store, key, func(ctx context.Context) (store.RankingEvaluation, error) {
		return s.Store.RankingEvaluationStatus(ctx, now, store.DefaultEvaluationHorizon, models)
	})
}

func rankingEvidenceJSON(e store.RankingEvaluation, err error) apiRankingEvidence {
	if err != nil {
		return apiRankingEvidence{Status: "unavailable"}
	}
	return apiRankingEvidence{
		Status: "unvalidated", HorizonDays: int(e.Horizon / (24 * time.Hour)),
		HuntScoreModel: e.Models.HuntScore, QueueModel: e.Models.HuntQueue, Preset: e.Models.Preset,
		HuntScoreDays: e.ScoreDays, QueueDays: e.QueueDays, PairedDays: e.PairedDays,
		MatureCuts: e.MatureCuts, ImmatureDays: e.ImmatureDays, LegacyDays: e.LegacyDays,
		UnpairedDays: e.UnpairedDays, IncompatibleDays: e.IncompatibleDays,
	}
}
