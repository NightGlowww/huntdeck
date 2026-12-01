package store

import (
	"context"
	"fmt"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Disclosed reports' timelines (see migration 0082): when each was first
// resolved and paid, read once per report.

// TimelineDue is a disclosed report whose timeline hasn't been read.
type TimelineDue struct {
	RowID    int64 // disclosed_reports.id
	ReportID string
}

// TimelinesDue returns up to limit of a platform's disclosed reports whose
// timeline hasn't been read, newest disclosure first.
func (s *Store) TimelinesDue(ctx context.Context, platformName string, limit int) ([]TimelineDue, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT d.id, d.report_id FROM disclosed_reports d JOIN programs p ON p.id = d.program_id
		WHERE d.timeline_at IS NULL AND p.platform = ? ORDER BY d.disclosed_at DESC, d.id LIMIT ?`, platformName, limit)
	if err != nil {
		return nil, fmt.Errorf("timelines due: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []TimelineDue
	for rows.Next() {
		var d TimelineDue
		if err := rows.Scan(&d.RowID, &d.ReportID); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SaveTimeline records what a disclosed report's timeline showed (nothing,
// if the platform no longer shows it) and that it was read.
func (t *Tx) SaveTimeline(ctx context.Context, rowID int64, tl platform.Timeline) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE disclosed_reports SET resolved_at = ?, bounty_awarded_at = ?, bounties_awarded = ?,
		timeline_at = ? WHERE id = ?`, tsPtr(tl.ResolvedAt), tsPtr(tl.BountyAt), tl.Bounties, t.now, rowID)
	return err
}
