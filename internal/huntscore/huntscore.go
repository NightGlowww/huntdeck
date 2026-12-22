// Package huntscore rates how worth hunting each program is right now: its
// HuntScore, 0 to 100, from four parts.
//
//   - Fresh: new attack surface. Recently added in-scope assets, each
//     worth less as it ages (half every two weeks) and more when it pays,
//     is severe, is a wildcard or brings a root domain new to the program;
//     plus new invites, launches, reopenings and raised bounty tables.
//   - Competition: how few others are likely hunting it. Report volume for
//     the size of the scope, ranked against the platform's other programs,
//     with invite-only (private) programs well ahead.
//   - Payout: bounty amounts and what was paid lately, ranked within the
//     platform. Programs without bounties score 0 here, and their whole
//     score is scaled down (vdpFactor).
//   - Response: how quickly and reliably the program answers.
//
// Numbers are ranked within each platform, and money within each currency, so units never mix
// across platforms. A part the platform gives nothing for counts as a bit
// below average (unknownScore), so known numbers win ties, and lowers the
// score's confidence. Every part lists its reasons.
// Ignored, paused and closed programs keep a score but are gated: never
// picked. Programs added by hand (store.Independent) aren't scored.
//
// Recently added in-scope targets get an asset score too (Targets): mostly
// how new they are, then what they're worth (kind, bounty, severity, a new
// root domain), whether other programs list them, and their program's
// competition, payout and response. Targets of gated programs aren't scored.
//
// Scoring reads only stored data and makes no requests.
package huntscore

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Window is how far back new scope and events count.
const Window = 90 * 24 * time.Hour

// vdpFactor scales the score of programs without bounties: new scope there
// is worth hunting, but less than the same on a program that pays.
const vdpFactor = 0.75

// unknownScore is what a part scores when the platform gives nothing to
// judge it by.
const unknownScore = 35

// Part keys, in display order.
const (
	Fresh       = "fresh"
	Competition = "competition"
	Payout      = "payout"
	Response    = "response"
)

// Preset is a named weighting of the parts.
type Preset struct {
	Key, Label string
	Weights    map[string]float64
}

// Presets are the weightings to choose from; the first is the default.
var Presets = []Preset{
	{"balanced", "Balanced", map[string]float64{Fresh: 0.35, Competition: 0.30, Payout: 0.25, Response: 0.10}},
	{"fresh", "New surface", map[string]float64{Fresh: 0.55, Competition: 0.20, Payout: 0.15, Response: 0.10}},
	{"payout", "Big payouts", map[string]float64{Fresh: 0.20, Competition: 0.20, Payout: 0.50, Response: 0.10}},
	{"quiet", "Low competition", map[string]float64{Fresh: 0.25, Competition: 0.50, Payout: 0.15, Response: 0.10}},
}

// PresetSetting is the settings key holding the chosen preset.
const PresetSetting = "huntscore.preset"

// FindPreset returns the preset with key, or the default.
func FindPreset(key string) Preset {
	for _, p := range Presets {
		if p.Key == key {
			return p
		}
	}
	return Presets[0]
}

// Refresh scores every live program with the saved preset and stores the
// results.
func Refresh(ctx context.Context, st *store.Store, now time.Time) error {
	set, err := st.Settings(ctx, PresetSetting)
	if err != nil {
		return err
	}
	d, err := st.ScoreData(ctx, now.Add(-Window))
	if err != nil {
		return fmt.Errorf("huntscore: read: %w", err)
	}
	preset := FindPreset(set[PresetSetting])
	scores := Compute(d, now, preset)
	if err := st.SaveHuntScoresAt(ctx, scores, ComputeTargets(d, scores, now), now, ModelVersion, preset.Key); err != nil {
		return fmt.Errorf("huntscore: save: %w", err)
	}
	return nil
}

// Compute scores every program in d.
func Compute(d store.ScoreData, now time.Time, preset Preset) []store.HuntScore {
	entries := map[int64][]store.ScoreEntry{}
	for _, e := range d.Recent {
		entries[e.ProgramID] = append(entries[e.ProgramID], e)
	}
	for id, es := range entries {
		slices.SortFunc(es, func(a, b store.ScoreEntry) int {
			if n := b.AddedAt.Compare(a.AddedAt); n != 0 {
				return n
			}
			if n := cmp.Compare(a.Identifier, b.Identifier); n != 0 {
				return n
			}
			return cmp.Compare(a.ID, b.ID)
		})
		entries[id] = es
	}
	raised := map[int64]time.Time{}
	for _, c := range d.Rewards {
		if !c.At.After(now) && topAmount(c.New) > topAmount(c.Old) && c.At.After(raised[c.ProgramID]) {
			raised[c.ProgramID] = c.At
		}
	}
	programs := make([]store.ScoreProgram, len(d.Programs))
	for i, p := range d.Programs {
		programs[i] = prepareEvidence(p, now)
	}
	r := newRanks(programs)
	out := make([]store.HuntScore, 0, len(d.Programs))
	for i, p := range programs {
		if p.Platform == store.Independent {
			continue // added by hand: no stats to judge them by, and no platform to rank them within
		}
		parts := []store.HuntPart{
			fresh(p, entries[p.ID], raised[p.ID], now),
			competition(p, r, now),
			payout(p, r, now),
			response(p, r),
		}
		source := d.Programs[i]
		det := store.HuntDetail{Parts: parts, Preset: preset.Key, At: now.UTC(), Model: ModelVersion,
			StatsStatus: evidenceStatus(source.StatsAt, now, StatsMaxAge), StatsAt: source.StatsAt, StatsSourceAt: source.StatsSourceAt}
		if source.AcceptedAt != nil || source.Accepted90d != nil || source.PayableAccepted90d != nil || source.ShownBounties90d != nil {
			det.AcceptedStatus, det.AcceptedAt = evidenceStatus(source.AcceptedAt, now, AcceptedMaxAge), source.AcceptedAt
		}
		if warning := evidenceWarning(source, now, false); warning != "" && hasDynamicStatistics(source) {
			for j := range det.Parts {
				if statsForPart(source, det.Parts[j].Key) {
					if !det.Parts[j].Known {
						det.Parts[j].Reasons = []string{warning}
					} else {
						det.Parts[j].Reasons = append(det.Parts[j].Reasons, warning)
					}
				}
			}
		}
		if (source.Accepted90d != nil && p.Accepted90d == nil) || (source.PayableAccepted90d != nil && p.PayableAccepted90d == nil) || (source.ShownBounties90d != nil && p.ShownBounties90d == nil) {
			warning := evidenceWarning(source, now, true)
			if !det.Parts[1].Known {
				det.Parts[1].Reasons = []string{warning}
			} else {
				det.Parts[1].Reasons = append(det.Parts[1].Reasons, warning)
			}
		}
		var known, total float64
		for i := range det.Parts {
			w := preset.Weights[det.Parts[i].Key]
			det.Parts[i].Weight = w
			det.Parts[i].Score = round1(det.Parts[i].Score)
			det.Score += w * det.Parts[i].Score
			total += w
			if det.Parts[i].Known {
				if det.Parts[i].Key == Payout && len(det.Parts[i].Comparisons) == 1 && det.Parts[i].Comparisons[0].Metric == "top" {
					known += 0.5 * w
				} else {
					known += w
				}
			}
		}
		det.Score /= total
		if det.Parts[1].Known && det.Parts[1].Score < 35 {
			det.Score *= 0.55 + 0.45*(det.Parts[1].Score/35.0)
			det.Parts[1].Reasons = append(det.Parts[1].Reasons, "Heavy crowding dampens overall HuntScore")
		}
		if p.OffersBounty && det.Parts[2].Known && det.Parts[2].Score < 25 {
			det.Score *= 0.75 + 0.25*(det.Parts[2].Score/25.0)
		}
		if !p.OffersBounty {
			det.Score *= vdpFactor
		}
		det.Score = round1(det.Score)
		switch share := known / total; {
		case share >= 0.85 && det.StatsStatus == evidenceCurrent:
			det.Confidence = "high"
		case share >= 0.6:
			det.Confidence = "medium"
		default:
			det.Confidence = "low"
		}
		switch {
		case p.Ignored:
			det.Gate = "ignored"
		case p.State == platform.StatePaused || p.State == platform.StateClosed:
			det.Gate = p.State
		case p.State != platform.StateOpen:
			det.Gate = "state_unknown"
		case p.InvitePending:
			det.Gate = "invite_pending"
		case p.ScopeUnavailable:
			det.Gate = "scope_unavailable"
		case p.ScopeSynced && p.InScope == 0:
			det.Gate = "scope_unavailable"
		case p.AuthTestingBanned && p.WebOrAPIScope:
			det.Gate = "auth_testing_banned"
		}
		out = append(out, store.HuntScore{ProgramID: p.ID, Detail: det})
	}
	return out
}
