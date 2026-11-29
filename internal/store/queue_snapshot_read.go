package store

import (
	"context"
	"database/sql"
	"time"
)

// QueueSnapshot is one read view of the filtered queue and its build evidence.
// Coverage describes the last build, while Facets applies current eligibility
// within this same database snapshot. Optional read errors never mean zero.
type QueueSnapshot struct {
	Rows, Gated                             []HuntQueueRow
	ComputedAt                              time.Time
	Facets                                  QueueFacetCounts
	Coverage                                QueueCoverage
	CoverageError, GatedError, DroppedError error
	Dropped                                 int
}

// HuntQueueSnapshot freezes both the database view and the relative age cutoff.
// The transaction/reader is local to this request: the Store's shared pools are
// never swapped, and WAL writers and unrelated readers remain free to proceed.
func (s *Store) HuntQueueSnapshot(ctx context.Context, f QueueFilter, limit, offset, gatedLimit int) (QueueSnapshot, error) {
	now := s.Now()
	tx, err := s.db.R.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return QueueSnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()
	out, err := readQueueSnapshot(ctx, tx, f, limit, offset, gatedLimit, now)
	if err != nil {
		return QueueSnapshot{}, err
	}
	if err = tx.Commit(); err != nil {
		return QueueSnapshot{}, err
	}
	return out, nil
}

func readQueueSnapshot(ctx context.Context, reader queueReader, f QueueFilter, limit, offset, gatedLimit int, now time.Time) (QueueSnapshot, error) {
	var out QueueSnapshot
	var err error
	out.Facets, err = queueFacetsFrom(ctx, reader, f, now)
	if err != nil {
		return out, err
	}
	out.Rows, err = queueTopFrom(ctx, reader, f, limit, offset, now)
	if err != nil {
		return out, err
	}
	out.Coverage, out.CoverageError = queueCoverageFrom(ctx, reader)
	out.ComputedAt, err = queueBuiltAtFrom(ctx, reader, out.Coverage, out.CoverageError)
	if err != nil {
		return out, err
	}
	if out.Facets.GatedTotal > 0 {
		out.Gated, out.GatedError = queueGatedFrom(ctx, reader, f, gatedLimit, now)
	}
	out.Dropped, out.DroppedError = queueDroppedFrom(ctx, reader)
	return out, nil
}
