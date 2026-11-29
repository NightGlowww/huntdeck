package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"
	"time"
)

func TestHuntQueueFacetsMatchFilteredCounts(t *testing.T) {
	q := newQueueTest(t)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	q.s.now = func() time.Time { return now }
	q.seed(t, queueSeedRows(now))
	// An unpaid target on a paying program distinguishes Paying from BountyOnly.
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE scope_entries SET bounty_eligible=0 WHERE identifier=?`, "https://api.acme.example.com"); err != nil {
		t.Fatal(err)
	}
	// One handoff matches a target, another its apex. Both programs also have
	// unscanned targets: distinct scanned and unscanned counts can overlap.
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE hunt_queue SET apex=? WHERE value=?`, "initech.example", "192.0.2.10"); err != nil {
		t.Fatal(err)
	}
	if err := q.s.MarkHandedOff(q.ctx, []ScanCandidate{
		{Target: "https://api.acme.example.com", Platform: "hackerone", Handle: "acme"},
		{Target: "initech.example", Platform: "bugcrowd", Handle: "initech"},
	}, "fixture-task"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		filter QueueFilter
		want   QueueFacetCounts
	}{
		{QueueFilter{}, QueueFacetCounts{Total: 6, ScannedYes: 2, ScannedNo: 4, GatedTotal: 3, GateCounts: map[string]int{"invite_pending": 2, "requirements_unmet": 1}}},
		{QueueFilter{Scanned: "yes"}, QueueFacetCounts{Total: 2, ScannedYes: 2, ScannedNo: 4}},
		{QueueFilter{OnePerProgram: true}, QueueFacetCounts{Total: 3, ScannedYes: 2, ScannedNo: 3, GatedTotal: 3, GateCounts: map[string]int{"invite_pending": 2, "requirements_unmet": 1}}},
		{QueueFilter{OnePerProgram: true, Scanned: "no"}, QueueFacetCounts{Total: 3, ScannedYes: 2, ScannedNo: 3, GatedTotal: 3, GateCounts: map[string]int{"invite_pending": 2, "requirements_unmet": 1}}},
		{QueueFilter{Paying: true}, QueueFacetCounts{Total: 4, ScannedYes: 2, ScannedNo: 2, GatedTotal: 2, GateCounts: map[string]int{"invite_pending": 2}}},
		{QueueFilter{BountyOnly: true}, QueueFacetCounts{Total: 3, ScannedYes: 1, ScannedNo: 2}},
		{QueueFilter{Added: "7d", BountyOnly: true}, QueueFacetCounts{Total: 1, ScannedYes: 1}},
	} {
		got, err := q.s.HuntQueueFacets(q.ctx, tc.filter)
		if err != nil || !sameQueueFacetCounts(got, tc.want) {
			t.Fatalf("filter %+v: facets %+v, error %v; want %+v", tc.filter, got, err, tc.want)
		}
	}

	filters := []QueueFilter{
		{}, {Platform: "hackerone"}, {Program: "hackerone/acme"}, {Kind: "url"},
		{Paying: true}, {BountyOnly: true}, {Added: "7d"}, {Added: "30d"},
		{Platform: "hackerone", Kind: "url", Paying: true, Added: "7d"},
		{Program: "hackerone/acme", Kind: "wildcard", BountyOnly: true, Added: "365d"},
		{Platform: "bugcrowd", Program: "bugcrowd/initech", Kind: "ip", Paying: true, BountyOnly: true, Added: "7d"},
		{Platform: "hackerone", Program: "bugcrowd/initech"},
		{Platform: "unknown"}, {Program: "invalid"}, {Program: "hackerone/' OR 1=1 --"},
	}
	for i, base := range filters {
		for _, one := range []bool{false, true} {
			for _, scanned := range []string{"", "yes", "no"} {
				t.Run(fmt.Sprintf("filter-%d/one-%t/scanned-%s", i, one, scanned), func(t *testing.T) {
					f := base
					f.OnePerProgram, f.Scanned = one, scanned
					got, err := q.s.HuntQueueFacets(q.ctx, f)
					if err != nil {
						t.Fatal(err)
					}
					for _, want := range []struct {
						scanned string
						got     int
					}{{scanned, got.Total}, {"yes", got.ScannedYes}, {"no", got.ScannedNo}} {
						f.Scanned = want.scanned
						n, _, err := q.s.HuntQueueCount(q.ctx, f)
						if err != nil || want.got != n {
							t.Fatalf("filter %+v: facet %d, count %d, error %v", f, want.got, n, err)
						}
					}
					f.Scanned = scanned
					gated, err := q.s.HuntQueueGatedCount(q.ctx, f)
					if err != nil || got.GatedTotal != gated {
						t.Fatalf("filter %+v: gated facet %d, count %d, error %v", f, got.GatedTotal, gated, err)
					}
					gates, err := q.s.HuntQueueGateCounts(q.ctx, f)
					if err != nil || !maps.Equal(got.GateCounts, gates) {
						t.Fatalf("filter %+v: gate facets %v, counts %v, error %v", f, got.GateCounts, gates, err)
					}
				})
			}
		}
	}
}

func TestHuntQueueFacetsRejectStaleEligibility(t *testing.T) {
	for _, tc := range []struct{ name, change, gate string }{
		{"paused", `UPDATE programs SET state='paused' WHERE handle='acme'`, "paused_or_closed"},
		{"removed", `UPDATE programs SET removed_at='2026-01-01' WHERE handle='acme'`, "removed"},
		{"ignored", `UPDATE programs SET ignored=1 WHERE handle='acme'`, "ignored"},
		{"invite", `UPDATE programs SET invite_pending=1 WHERE handle='acme'`, "invite_pending"},
		{"scope-unavailable", `UPDATE programs SET scope_unavailable_at='2026-01-01' WHERE handle='acme'`, "scope_unavailable"},
		{"scope-removed", `UPDATE scope_entries SET removed_at='2026-01-01'`, "scope_unavailable"},
		{"scope-out", `UPDATE scope_entries SET in_scope=0`, "scope_unavailable"},
		{"target-score-removed", `DELETE FROM target_scores`, "scope_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := newQueueTest(t)
			q.seed(t, []queueSeed{{"acme", "domain", "live.example.com", 80, "", q.s.Now()}})
			before, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{})
			if err != nil || !sameQueueFacetCounts(before, QueueFacetCounts{Total: 1, ScannedNo: 1}) {
				t.Fatalf("fixture before mutation: %+v, %v", before, err)
			}
			if _, err := q.s.db.W.ExecContext(q.ctx, tc.change); err != nil {
				t.Fatal(err)
			}
			for _, one := range []bool{false, true} {
				got, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{OnePerProgram: one})
				if err != nil || !sameQueueFacetCounts(got, QueueFacetCounts{GatedTotal: 1, GateCounts: map[string]int{tc.gate: 1}}) {
					t.Fatalf("stale eligibility remains in facets: %+v, %v", got, err)
				}
			}
		})
	}
}

func TestHuntQueueFacetsEmptyAndReadFailure(t *testing.T) {
	q := newQueueTest(t)
	got, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{OnePerProgram: true, Scanned: "yes"})
	if err != nil || !sameQueueFacetCounts(got, QueueFacetCounts{}) {
		t.Fatalf("empty facets: %+v, %v", got, err)
	}
	ctx, cancel := context.WithCancel(q.ctx)
	cancel()
	if _, err := q.s.HuntQueueFacets(ctx, QueueFilter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled query error = %v", err)
	}
	if _, err := q.s.db.W.ExecContext(q.ctx, `DROP TABLE scan_handoffs`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{}); err == nil {
		t.Fatal("unreadable facets must not become successful empty counts")
	}
}

func sameQueueFacetCounts(a, b QueueFacetCounts) bool {
	return a.Total == b.Total && a.ScannedYes == b.ScannedYes && a.ScannedNo == b.ScannedNo && a.GatedTotal == b.GatedTotal && maps.Equal(a.GateCounts, b.GateCounts)
}

func TestHuntQueueFacetsGatedRowsDoNotDeduplicatePrograms(t *testing.T) {
	q := newQueueTest(t)
	q.seed(t, []queueSeed{
		{"acme", "domain", "first.example.com", 0, "invite_pending", time.Time{}},
		{"acme", "domain", "second.example.com", 0, "invite_pending", time.Time{}},
	})
	if err := q.s.MarkHandedOff(q.ctx, []ScanCandidate{{Target: "first.example.com", Platform: "hackerone", Handle: "acme"}}, "fixture-gated-task"); err != nil {
		t.Fatal(err)
	}
	for _, one := range []bool{false, true} {
		for _, scan := range []string{"", "yes", "no"} {
			n := 2
			if scan != "" {
				n = 1
			}
			got, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{OnePerProgram: one, Scanned: scan, Program: "hackerone/acme"})
			want := QueueFacetCounts{GatedTotal: n, GateCounts: map[string]int{"invite_pending": n}}
			if err != nil || !sameQueueFacetCounts(got, want) {
				t.Fatalf("one=%v scanned=%q: got %+v, error %v; want %+v", one, scan, got, err, want)
			}
		}
	}
	// A current program gate supersedes the stored gate on every row.
	if _, err := q.s.db.W.ExecContext(q.ctx, `UPDATE programs SET ignored=1 WHERE handle='acme'`); err != nil {
		t.Fatal(err)
	}
	got, err := q.s.HuntQueueFacets(q.ctx, QueueFilter{OnePerProgram: true})
	if err != nil || !sameQueueFacetCounts(got, QueueFacetCounts{GatedTotal: 2, GateCounts: map[string]int{"ignored": 2}}) {
		t.Fatalf("current gate: %+v, %v", got, err)
	}
}
