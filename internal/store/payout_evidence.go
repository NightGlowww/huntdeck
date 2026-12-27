package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ProgramPayments is public report evidence, independent of the program's
// advertised ranges and rolling estimates. The two feeds for an overlapping
// report are reconciled in paidUnion. A report may carry several awards.
type ProgramPayments struct {
	PaidReports, AmountsShown int
	LastPaidAt                *time.Time
	BySeverity                map[string]SeverityPayments
}

// SeverityPayments keeps separate denominators for awards and visible
// amounts. Sum and Max have meaning only when AmountsShown is positive.
type SeverityPayments struct {
	PaidReports, AmountsShown int
	Sum, Max                  float64
}

// PaymentsFor reads one page of programs together. It never reads private
// report contents, uses acceptance dates for awards, or imputes amounts.
func (s *Store) PaymentsFor(ctx context.Context, ids []int64) (map[int64]ProgramPayments, error) {
	// Repeated pages use the same immutable report roll-up. Every commit
	// invalidates the memo, including timeline and disclosure updates.
	if len(ids) > 1 {
		return Memo(ctx, s, fmt.Sprint("payments:", ids), func(ctx context.Context) (map[int64]ProgramPayments, error) {
			return s.readPayments(ctx, ids)
		})
	}
	return s.readPayments(ctx, ids)
}

func (s *Store) readPayments(ctx context.Context, ids []int64) (map[int64]ProgramPayments, error) {
	out := make(map[int64]ProgramPayments, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	//nolint:gosec // only placeholders are concatenated; ids are parameters
	rows, err := s.db.R.QueryContext(ctx, paidUnion+`
		SELECT program_id, severity, priority, COUNT(*), COUNT(bounty),
			COALESCE(SUM(bounty),0), COALESCE(MAX(bounty),0), MAX(award_at)
		FROM paid WHERE program_id IN (`+placeholders(len(ids))+`)
		GROUP BY program_id, severity, priority`, args...)
	if err != nil {
		return nil, fmt.Errorf("program payments: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id int64
		var row PaidRow
		var sums SeverityPayments
		var last sql.NullString
		if err := rows.Scan(&id, &row.Severity, &row.Priority, &sums.PaidReports, &sums.AmountsShown, &sums.Sum, &sums.Max, &last); err != nil {
			return nil, err
		}
		p := out[id]
		p.PaidReports += sums.PaidReports
		p.AmountsShown += sums.AmountsShown
		if at := parseTSPtr(last); at != nil && !at.IsZero() && (p.LastPaidAt == nil || at.After(*p.LastPaidAt)) {
			p.LastPaidAt = at
		}
		if p.BySeverity == nil {
			p.BySeverity = make(map[string]SeverityPayments)
		}
		sev := row.SevKey()
		switch sev {
		case "critical", "high", "medium", "low", "none":
		default:
			sev = "unknown"
		}
		bucket := p.BySeverity[sev]
		bucket.PaidReports += sums.PaidReports
		bucket.AmountsShown += sums.AmountsShown
		bucket.Sum += sums.Sum
		bucket.Max = max(bucket.Max, sums.Max)
		p.BySeverity[sev] = bucket
		out[id] = p
	}
	return out, rows.Err()
}
