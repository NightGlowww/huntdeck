package store

import (
	"context"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func naivePaidFacets(all []PaidRow, f PaidFilter, cutoffs []time.Time, minimums []float64) PaidFacets {
	out := PaidFacets{
		Platforms:  map[string]int{},
		Visibility: map[string]int{},
		Since:      make([]int, len(cutoffs)),
		AtLeast:    make([]int, len(minimums)),
		Sum:        map[string]float64{},
	}
	for _, r := range all {
		vis := "public"
		if r.Program.Private {
			vis = "private"
		}
		okPlatform := f.Platform == "" || r.Program.Platform == f.Platform
		okVis := f.Visibility == "" || vis == f.Visibility
		inS := f.Since.IsZero() || !r.PaidAt.Before(f.Since)
		okMin := f.MinBounty <= 0 || (r.Bounty != nil && *r.Bounty >= f.MinBounty)
		okDisc := r.Disclosed() || !f.DisclosedOnly

		if okVis && inS && okMin && okDisc {
			out.Platforms[r.Program.Platform]++
		}
		if okPlatform && inS && okMin && okDisc {
			out.Visibility[vis]++
		}
		if okPlatform && okVis && inS && okDisc {
			for i, c := range cutoffs {
				if !r.PaidAt.Before(c) {
					out.Since[i]++
				}
			}
		}
		if okPlatform && okVis && inS && okDisc {
			for i, m := range minimums {
				if r.Bounty != nil && *r.Bounty >= m {
					out.AtLeast[i]++
				}
			}
		}
		if okPlatform && okVis && inS && okMin && r.Disclosed() {
			out.Disclosed++
		}
		if okPlatform && okVis && inS && okMin && okDisc {
			if r.Bounty != nil {
				out.Sum[r.Currency] += *r.Bounty
			} else {
				out.Hidden++
			}
		}
	}
	return out
}

func TestPaidAndFacetsParity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })

	exec(t, s, `
		INSERT INTO programs (id, platform, handle, name, url, private, state, offers_bounty, currency, raw, first_seen_at, last_seen_at)
		VALUES
			(1, 'hackerone', 'acme', 'Acme Corp', 'https://example.com/acme', 0, 'open', 1, 'USD', '{}', '2026-01-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z'),
			(2, 'hackerone', 'vault', 'Vault Priv', 'https://example.com/vault', 1, 'open', 1, 'EUR', '{}', '2026-01-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z'),
			(3, 'bugcrowd', 'eurobank', 'Euro Bank', 'https://example.com/eurobank', 0, 'open', 1, 'EUR', '{}', '2026-01-01T00:00:00.000Z', '2026-12-01T00:00:00.000Z');

		-- Resolved reports (undisclosed, disclosed overlap, hidden bounty, and non-bounty excluded).
		INSERT INTO resolved_reports (program_id, report_id, submitted_at, resolved_at, action, bounty, reporter, first_seen_at, updated_at)
		VALUES
			(1, 'r1', '2026-12-01T00:00:00.000Z', '2026-12-15T00:00:00.000Z', 'bounty', 2500.5, 'alice', '2026-12-15T00:00:00.000Z', '2026-12-15T00:00:00.000Z'),
			(1, 'r2', '2026-11-01T00:00:00.000Z', '2026-11-20T00:00:00.000Z', 'bounty', NULL, 'bob', '2026-11-20T00:00:00.000Z', '2026-11-20T00:00:00.000Z'),
			(1, 'r3', '2026-10-01T00:00:00.000Z', '2026-10-10T00:00:00.000Z', 'resolved', NULL, 'skip', '2026-10-10T00:00:00.000Z', '2026-10-10T00:00:00.000Z'),
			(2, 'r4', '2026-08-01T00:00:00.000Z', '2026-08-15T00:00:00.000Z', 'resolved', 12000, 'carol', '2026-08-15T00:00:00.000Z', '2026-08-15T00:00:00.000Z'),
			(1, 'd1', '2026-12-02T00:00:00.000Z', '2026-12-10T00:00:00.000Z', 'bounty', 5000, 'dave', '2026-12-10T00:00:00.000Z', '2026-12-10T00:00:00.000Z');

		-- Disclosed reports (d1 overlaps r.d1 so counts once; d2 has NULL bounty with bounties_awarded > 0).
		INSERT INTO disclosed_reports (program_id, report_id, title, severity, bounty, bounties_awarded, submitted_at, resolved_at, disclosed_at, url, reporter, first_seen_at, updated_at)
		VALUES
			(1, 'd1', 'Stored XSS in billing', 'high', 5000, 1, '2026-12-02T00:00:00.000Z', '2026-12-10T00:00:00.000Z', '2026-12-12T00:00:00.000Z', 'https://example.com/reports/d1', 'dave', '2026-12-12T00:00:00.000Z', '2026-12-12T00:00:00.000Z'),
			(2, 'd2', 'Auth bypass in SSO', 'critical', NULL, 1, '2026-01-01T00:00:00.000Z', '2026-02-01T00:00:00.000Z', '2026-03-01T00:00:00.000Z', 'https://example.com/reports/d2', 'eve', '2026-03-01T00:00:00.000Z', '2026-03-01T00:00:00.000Z');

		-- Bugcrowd accepted reports (multi-currency EUR + hidden bounty excluded).
		INSERT INTO accepted_reports (program_id, report_id, submitted_at, accepted_at, priority, bounty, reporter, first_seen_at, updated_at)
		VALUES
			(3, 'a1', '2026-12-10T00:00:00.000Z', '2026-12-16T00:00:00.000Z', 1, 55000, 'frank', '2026-12-16T00:00:00.000Z', '2026-12-16T00:00:00.000Z'),
			(3, 'a2', '2026-11-01T00:00:00.000Z', '2026-11-10T00:00:00.000Z', 3, 750, 'grace', '2026-11-10T00:00:00.000Z', '2026-11-10T00:00:00.000Z'),
			(3, 'a3', '2026-11-01T00:00:00.000Z', '2026-11-11T00:00:00.000Z', 4, NULL, 'skip2', '2026-11-11T00:00:00.000Z', '2026-11-11T00:00:00.000Z');
	`)

	cutoffs := []time.Time{
		now.Add(-7 * 24 * time.Hour),
		now.Add(-30 * 24 * time.Hour),
		now.Add(-90 * 24 * time.Hour),
		now.Add(-365 * 24 * time.Hour),
	}
	filters := []PaidFilter{
		{},
		{Platform: "hackerone"},
		{Platform: "bugcrowd"},
		{Visibility: "public"},
		{Visibility: "private"},
		{MinBounty: 1000},
		{MinBounty: 2500.5}, // falls between standard minimums
		{MinBounty: 100000},
		{DisclosedOnly: true},
		{Since: now.Add(-30 * 24 * time.Hour)},
		{Platform: "hackerone", Visibility: "private", MinBounty: 1000},
		{Query: "xss"},
		{Query: "euro"},
	}
	minSets := [][]float64{
		{1000, 5000, 10000, 50000},
		{5000, 1000, 50000, 1000, 0}, // unsorted with duplicate and zero
		nil,
	}

	for _, minimums := range minSets {
		for _, f := range filters {
			all, total, err := s.Paid(ctx, PaidFilter{Query: f.Query, Limit: 1 << 20})
			if err != nil {
				t.Fatalf("Paid(%q): %v", f.Query, err)
			}
			if total != len(all) {
				t.Fatalf("Paid total = %d, len = %d", total, len(all))
			}

			got, err := s.PaidFacetsFor(ctx, f, cutoffs, minimums)
			if err != nil {
				t.Fatalf("PaidFacetsFor(%+v, %v): %v", f, minimums, err)
			}
			want := naivePaidFacets(all, f, cutoffs, minimums)

			if !reflect.DeepEqual(got.Platforms, want.Platforms) {
				t.Errorf("filter %+v mins %v: Platforms = %v, want %v", f, minimums, got.Platforms, want.Platforms)
			}
			if !reflect.DeepEqual(got.Visibility, want.Visibility) {
				t.Errorf("filter %+v mins %v: Visibility = %v, want %v", f, minimums, got.Visibility, want.Visibility)
			}
			if !reflect.DeepEqual(got.Since, want.Since) {
				t.Errorf("filter %+v mins %v: Since = %v, want %v", f, minimums, got.Since, want.Since)
			}
			if !reflect.DeepEqual(got.AtLeast, want.AtLeast) {
				t.Errorf("filter %+v mins %v: AtLeast = %v, want %v", f, minimums, got.AtLeast, want.AtLeast)
			}
			if got.Disclosed != want.Disclosed || got.Hidden != want.Hidden {
				t.Errorf("filter %+v mins %v: Disclosed=%d Hidden=%d, want %d %d",
					f, minimums, got.Disclosed, got.Hidden, want.Disclosed, want.Hidden)
			}
			if len(got.Sum) != len(want.Sum) {
				t.Errorf("filter %+v mins %v: Sum = %v, want %v", f, minimums, got.Sum, want.Sum)
			}
			for cur, wv := range want.Sum {
				if math.Abs(got.Sum[cur]-wv) > 1e-9 {
					t.Errorf("filter %+v mins %v: Sum[%s] = %v, want %v", f, minimums, cur, got.Sum[cur], wv)
				}
			}
		}
	}

	// Verify CROSS JOIN keeps SQLite from building an automatic covering index on paid.
	planRows, err := s.db.R.QueryContext(ctx, `EXPLAIN QUERY PLAN `+paidUnion+`
		SELECT x.report_id FROM paid x CROSS JOIN programs p ON p.id = x.program_id ORDER BY x.paid_at DESC LIMIT 100`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = planRows.Close() }()
	var plan []string
	for planRows.Next() {
		var id, parent, notused int
		var detail string
		if err := planRows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if err := planRows.Err(); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(plan, "\n")
	if strings.Contains(joined, "AUTOMATIC COVERING INDEX") {
		t.Fatalf("unexpected automatic covering index in Paid query plan:\n%s", joined)
	}
}
