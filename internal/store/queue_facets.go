package store

import (
	"context"
	"fmt"
	"time"
)

// QueueFacetCounts counts the selected queue and both scanner choices. With
// OnePerProgram a program can occur on both sides, so their sum need not equal
// the unfiltered total.
type QueueFacetCounts struct {
	Total, ScannedYes, ScannedNo int
	GatedTotal                   int
	GateCounts                   map[string]int
}

// HuntQueueFacets evaluates current eligibility once for all queue counts.
// Scanner choices ignore the current Scanned selection but retain every other
// filter; Total and gate counts include Scanned. Ranked counts honor
// OnePerProgram after filtering; gated counts always count rows, matching
// HuntQueueGatedCount and HuntQueueGateCounts.
func (s *Store) HuntQueueFacets(ctx context.Context, f QueueFilter) (QueueFacetCounts, error) {
	return queueFacetsFrom(ctx, s.db.R, f, s.Now())
}

func queueFacetsFrom(ctx context.Context, reader queueReader, f QueueFilter, now time.Time) (QueueFacetCounts, error) {
	scanned := f.Scanned
	f.Scanned = ""
	where, args := f.whereAt(now)
	count, distinct, value := "COUNT(*)", "", "1"
	if f.OnePerProgram {
		count, distinct, value = "COUNT(DISTINCT program_id)", "DISTINCT ", "program_id"
	}
	const handedOff = `EXISTS (SELECT 1 FROM scan_handoffs h WHERE (h.target = q.value OR h.target = q.apex) AND h.state <> 'skipped')`
	gateCount := "COUNT(*)"
	switch scanned {
	case "yes":
		gateCount = "COUNT(CASE WHEN handed_off THEN 1 END)"
	case "no":
		gateCount = "COUNT(CASE WHEN NOT handed_off THEN 1 END)"
	}
	// Materialize the classification so the SELECT and GROUP BY cannot repeat
	// its live-scope lookup for each aggregate. The filter is applied once;
	// LEFT JOIN retains stale/missing target scores as gated rows.
	//nolint:gosec // fragments are internal constants; every filter value stays bound in args
	query := `WITH classified AS MATERIALIZED (
		SELECT q.program_id, ` + queueGateSQL + ` AS current_gate, ` + handedOff + ` AS handed_off` +
		queueFromSQL + ` WHERE 1=1` + where + `)
		SELECT current_gate, ` + count +
		`, COUNT(` + distinct + `CASE WHEN handed_off THEN ` + value + ` END)` +
		`, COUNT(` + distinct + `CASE WHEN NOT handed_off THEN ` + value + ` END)` +
		`, ` + gateCount + ` FROM classified GROUP BY current_gate`
	//nolint:gosec // all fragments are internal constants; filter values are bound
	rows, err := reader.QueryContext(ctx, query, args...)
	if err != nil {
		return QueueFacetCounts{}, fmt.Errorf("queue facets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := QueueFacetCounts{GateCounts: map[string]int{}}
	for rows.Next() {
		var gate string
		var total, yes, no, gated int
		if err := rows.Scan(&gate, &total, &yes, &no, &gated); err != nil {
			return QueueFacetCounts{}, fmt.Errorf("queue facets: %w", err)
		}
		if gate == "" {
			out.Total, out.ScannedYes, out.ScannedNo = total, yes, no
		} else if gated > 0 {
			out.GateCounts[gate] = gated
			out.GatedTotal += gated
		}
	}
	if err := rows.Err(); err != nil {
		return QueueFacetCounts{}, fmt.Errorf("queue facets: %w", err)
	}
	switch scanned {
	case "yes":
		out.Total = out.ScannedYes
	case "no":
		out.Total = out.ScannedNo
	}
	return out, nil
}
