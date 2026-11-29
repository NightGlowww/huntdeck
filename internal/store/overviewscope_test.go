package store

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Both query arms describe the same history: targets can come from any asset
// type, but a removed wildcard entry falls back to its identifier only when it
// has no targets at all. Duplicate targets and overlapping entries count once
// per program and month, including the exact add/remove boundary.
func TestOverviewWildcardsScopeHistory(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	exec := func(q string, args ...any) sql.Result {
		t.Helper()
		result, err := s.db.W.ExecContext(ctx, q, args...)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	for _, program := range []struct {
		name, platform, state string
		private, removed      bool
	}{{"public", "alpha", "open", false, false}, {"private", "alpha", "open", true, false}, {"other", "beta", "open", false, false}, {"paused", "alpha", "paused", false, false}, {"removed", "alpha", "open", false, true}} {
		var id int64
		err := s.Write(ctx, func(tx *Tx) error {
			var err error
			id, err = tx.UpsertProgram(ctx, program.platform, platform.Program{Handle: program.name, Name: program.name, URL: "https://example.com", State: program.state, Private: program.private})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if program.removed {
			exec(`UPDATE programs SET removed_at = ? WHERE id = ?`, ts(now), id)
		}
		for i, entry := range []struct {
			kind, identifier string
			added, removed   any
			bound, inScope   bool
			targets          []string
			targetKind       string
		}{
			{"url", "https://example.com", "2026-07-01T00:00:00.000Z", "2026-09-01T00:00:00.000Z", false, true, []string{"*.shared.example", "*.shared.example"}, "wildcard"},
			{"wildcard", "*.shared.example", "2026-09-01T00:00:00.000Z", nil, false, true, []string{"*.shared.example"}, "wildcard"},
			{"url", "https://bound.example", "2026-11-01T00:00:00.000Z", nil, true, true, []string{"*.bound.example"}, "wildcard"},
			{"wildcard", "*.HISTORY.EXAMPLE", "2026-08-01T00:00:00.000Z", "2026-10-01T00:00:00.000Z", false, true, nil, ""},
			{"wildcard", "*.history.example", nil, "2026-09-01T00:00:00.000Z", false, true, nil, ""},
			{"wildcard", "*.unexpanded.example", nil, nil, false, true, nil, ""},
			{"wildcard", "*.has-domain.example", nil, "2026-10-01T00:00:00.000Z", false, true, []string{"has-domain.example"}, "domain"},
			{"wildcard", "*.out.example", nil, nil, false, false, []string{"*.out.example"}, "wildcard"},
		} {
			result := exec(`INSERT INTO scope_entries (program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier, bounty_eligible, content_hash, first_seen_at, updated_at, added_at, added_bound, removed_at)
    VALUES (?, ?, ?, ?, 'fixture', ?, 1, 'fixture', ?, ?, ?, ?, ?)`, id, fmt.Sprint(i), entry.inScope, entry.kind, entry.identifier, ts(now), ts(now), entry.added, entry.bound, entry.removed)
			eid, err := result.LastInsertId()
			if err != nil {
				t.Fatal(err)
			}
			for _, target := range entry.targets {
				exec(`INSERT INTO scope_targets (scope_entry_id, program_id, kind, value) VALUES (?, ?, ?, ?)`, eid, id, entry.targetKind, target)
			}
		}
	}
	ends := []time.Time{now.AddDate(0, -2, 0), now.AddDate(0, -1, 0), now}
	for _, tc := range []struct {
		name, platform, visibility string
		want                       map[string][]int
	}{
		{"all", "", "", map[string][]int{"alpha": {6, 6, 4}, "beta": {3, 3, 2}}},
		{"public", "", "public", map[string][]int{"alpha": {3, 3, 2}, "beta": {3, 3, 2}}},
		{"private", "", "private", map[string][]int{"alpha": {3, 3, 2}}},
		{"selected-platform", "alpha", "", map[string][]int{"alpha": {6, 6, 4}}},
		{"selected-private", "alpha", "private", map[string][]int{"alpha": {3, 3, 2}}},
		{"empty-platform", "missing", "", map[string][]int{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := map[string][]int{}
			err := s.wildcardsByMonth(ctx, []any{sql.Named("platform", tc.platform), sql.Named("visibility", tc.visibility)}, ends, func(p string, i int) {
				if got[p] == nil {
					got[p] = make([]int, len(ends))
				}
				got[p][i]++
			})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("wildcard history = %v, want %v", got, tc.want)
			}
		})
	}
}
