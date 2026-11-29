package store

import (
	"context"
	"database/sql"
	"time"
)

// PlatformStatsDays reads the three Stats chart series in one ordered pass.
// Each column keeps its own last non-NULL observation per program and day;
// a later snapshot missing that column must not erase an earlier observation.
// PlatformDays remains the independent single-column reader.
func (s *Store) PlatformStatsDays(ctx context.Context, since time.Time, platformName, visibility string) (map[string]map[string][]ProgramDay, error) {
	columns := [...]string{DayReports90d, DayPaid90d, DayDecisionHours}
	var series [3]map[string][]ProgramDay
	out := make(map[string]map[string][]ProgramDay, len(columns))
	for i, column := range columns {
		series[i] = map[string][]ProgramDay{}
		out[column] = series[i]
	}
	args := []any{sql.Named("since", ts(since)), sql.Named("platform", platformName), sql.Named("visibility", visibility)}
	// A non-paying program still contributes reports and response times, but
	// never its paid amount. Keep the same currency fallback as PlatformDays.
	const query = `SELECT p.platform, s.program_id, substr(s.captured_at, 1, 10),
		s.reports_90d, CASE WHEN p.offers_bounty = 1 THEN s.bounties_paid_90d END, s.validation_hours,
		COALESCE(NULLIF(s.currency, ''), p.currency, '')
		FROM program_public_stats s JOIN programs p ON p.id = s.program_id
		WHERE p.removed_at IS NULL AND ` + statsScope + ` AND s.captured_at >= :since
			AND (s.reports_90d IS NOT NULL OR s.validation_hours IS NOT NULL
				OR (p.offers_bounty = 1 AND s.bounties_paid_90d IS NOT NULL))
		ORDER BY p.platform, substr(s.captured_at, 1, 10), s.program_id, s.captured_at`
	dates := make(map[string]time.Time)
	err := s.each(ctx, query, args, func(rows *sql.Rows) error {
		var p, day string
		var d ProgramDay
		var values [3]sql.NullFloat64
		if err := rows.Scan(&p, &d.ProgramID, &day, &values[0], &values[1], &values[2], &d.Currency); err != nil {
			return err
		}
		at, ok := dates[day]
		if !ok {
			var err error
			at, err = time.Parse(time.DateOnly, day)
			if err != nil {
				return err
			}
			// Normally one year is charted. Longer windows or future snapshots
			// still count in full without growing this parsing cache unbounded.
			if len(dates) < 366 {
				dates[day] = at
			}
		}
		d.Day = at
		for i, value := range values {
			if !value.Valid {
				continue
			}
			d.Value = value.Float64
			list := series[i][p]
			if n := len(list); n > 0 && list[n-1].ProgramID == d.ProgramID && list[n-1].Day.Equal(at) {
				list[n-1] = d
			} else {
				list = append(list, d)
			}
			series[i][p] = list
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	paid := out[DayPaid90d]
	if err := s.estimatedPaidDays(ctx, since, args, paid); err != nil {
		return out, err
	}
	return out, s.boardPaidDays(ctx, since, args, paid)
}
