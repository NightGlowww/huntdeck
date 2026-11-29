package store

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Hidden means an award exists but no report on that program shows an amount.
// A zero is still shown, and an amount on another program must not exclude it.
func TestHiddenBountyAveragesEquivalent(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	low, high, shown, zero := 400.0, 600.0, 1000.0, 0.0
	type report struct {
		action string
		bounty *float64
	}
	hidden := report{action: platform.ActionBounty}
	cases := []struct {
		name     string
		private  bool
		reports  []report
		low      *float64
		high     *float64
		wantMean float64
	}{
		{"hidden", false, []report{hidden, hidden, {action: platform.ActionResolved}}, &low, &high, 500},
		{"private-hidden", true, []report{hidden}, &low, &high, 500},
		{"shown", false, []report{hidden, {platform.ActionBounty, &shown}}, &low, &high, 0},
		{"shown-zero", false, []report{hidden, {platform.ActionBounty, &zero}}, &low, &high, 0},
		{"other-action-shows-amount", false, []report{hidden, {platform.ActionResolved, &shown}}, &low, &high, 0},
		{"no-awards", false, []report{{action: platform.ActionResolved}}, &low, &high, 0},
		{"no-reports", false, nil, &low, &high, 0},
		{"no-average-low", false, []report{hidden}, nil, &high, 0},
		{"no-average-high", false, []report{hidden}, &low, nil, 0},
		{"zero-average", false, []report{hidden}, &zero, &zero, 0},
	}
	ids := make(map[string]int64)
	wantAll, wantPrivate := map[int64]float64{}, map[int64]float64{}
	if err := s.Write(ctx, func(tx *Tx) error {
		for _, tc := range cases {
			id, err := tx.UpsertProgram(ctx, "hackerone", platform.Program{
				Handle: tc.name, Name: tc.name, URL: "https://example.com/" + tc.name,
				State: "open", OffersBounty: true, Currency: "USD", Private: tc.private,
			})
			if err != nil {
				return err
			}
			ids[tc.name] = id
			if tc.wantMean > 0 {
				wantAll[id] = tc.wantMean
				if tc.private {
					wantPrivate[id] = tc.wantMean
				}
			}
			if err := tx.RecordProgramStats(ctx, id, platform.ProgramStats{AvgBountyLow: tc.low, AvgBountyHigh: tc.high}); err != nil {
				return err
			}
			for i, r := range tc.reports {
				if _, err := tx.SaveResolution(ctx, id, platform.Resolution{
					ID: fmt.Sprintf("%s-%d", tc.name, i), ActivityAt: now.Add(-time.Hour), Action: r.action, Bounty: r.bounty,
				}); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run("single-"+tc.name, func(t *testing.T) {
			avg, hidden, err := s.hiddenBountyAverage(ctx, ids[tc.name])
			if err != nil || hidden != (tc.wantMean > 0) || (hidden && avg != tc.wantMean) {
				t.Fatalf("single average = %v, hidden = %v, error = %v; want %v", avg, hidden, err, tc.wantMean)
			}
			sum, err := s.ProgramResolutions(ctx, ids[tc.name], now, 12)
			if err != nil {
				t.Fatal(err)
			}
			if (sum.BountyAverage != nil) != hidden || (hidden && *sum.BountyAverage != tc.wantMean) {
				t.Fatalf("program summary average = %v; hidden = %v, want %v", sum.BountyAverage, hidden, tc.wantMean)
			}
		})
	}

	for _, tc := range []struct {
		name, where string
		args        []any
		want        map[int64]float64
	}{
		{"mixed-programs", "p.removed_at IS NULL", nil, wantAll},
		{"visibility", "p.removed_at IS NULL AND p.private = ?", []any{true}, wantPrivate},
		{"one-hidden", "p.id = ?", []any{ids["hidden"]}, map[int64]float64{ids["hidden"]: 500}},
		{"empty", "p.id = ?", []any{int64(-1)}, map[int64]float64{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.hiddenBountyAverages(ctx, tc.where, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("averages = %v, want %v", got, tc.want)
			}
			// Keep the pre-optimization query independent from the implementation.
			legacy := map[int64]float64{}
			err = s.each(ctx, `SELECT p.id, (st.avg_bounty_low + st.avg_bounty_high) / 2.0 FROM programs p
				JOIN program_public_stats st ON st.program_id = p.id AND st.captured_at = (
					SELECT MAX(x.captured_at) FROM program_public_stats x WHERE x.program_id = p.id AND x.avg_bounty_low IS NOT NULL)
				WHERE st.avg_bounty_low IS NOT NULL AND st.avg_bounty_high IS NOT NULL
					AND EXISTS (SELECT 1 FROM resolved_reports r WHERE r.program_id = p.id AND r.action = 'bounty')
					AND NOT EXISTS (SELECT 1 FROM resolved_reports r WHERE r.program_id = p.id AND r.bounty IS NOT NULL)
					AND `+tc.where, tc.args, func(rows *sql.Rows) error {
				var id int64
				var avg float64
				if err := rows.Scan(&id, &avg); err != nil {
					return err
				}
				if avg > 0 {
					legacy[id] = avg
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, legacy) {
				t.Fatalf("averages = %v, legacy query = %v", got, legacy)
			}
		})
	}
}
