package syncer

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Disclosed reports' timelines (when each was resolved and paid) are read
// once per report, newest disclosure first, a bounded number per poll:
// after the first backfill, only newly disclosed reports are left.
const (
	timelinesQuick = 300
	timelinesFull  = 3000
	// timelineChunk is how many are read between saves, so progress is
	// kept if a poll stops.
	timelineChunk = 30
)

// syncTimelines reads the timelines of disclosed reports that don't have
// one yet and returns how many it read. What was read before an error is
// kept.
func (s *Syncer) syncTimelines(ctx context.Context, log *slog.Logger, tf platform.TimelineFetcher, platformName string,
	full bool) (read int, err error) {
	limit := timelinesQuick
	if full {
		limit = timelinesFull
	}
	due, err := s.store.TimelinesDue(ctx, platformName, limit)
	if err != nil {
		return 0, fmt.Errorf("report timelines: %w", err)
	}
	if len(due) > 0 {
		log.Info("reading report timelines", "reports", len(due))
	}
	for start := 0; start < len(due); start += timelineChunk {
		chunk := due[start:min(start+timelineChunk, len(due))]
		ids := make([]string, len(chunk))
		for i, d := range chunk {
			ids[i] = d.ReportID
		}
		got, ferr := tf.FetchTimelines(ctx, ids)
		got = got[:min(len(got), len(chunk))]
		if len(got) > 0 {
			if err := s.store.Write(ctx, func(tx *store.Tx) error {
				for i, tl := range got {
					if tl.ID != chunk[i].ReportID {
						return fmt.Errorf("timeline for %s where %s was asked", tl.ID, chunk[i].ReportID)
					}
					if err := tx.SaveTimeline(ctx, chunk[i].RowID, tl); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return read, fmt.Errorf("report timelines: %w", err)
			}
			read += len(got)
		}
		if ferr != nil {
			return read, fmt.Errorf("report timelines: %w", ferr)
		}
	}
	return read, nil
}
