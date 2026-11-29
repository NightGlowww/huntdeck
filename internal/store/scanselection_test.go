package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

func seedSelectedScan(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	ids := map[string]int64{}
	ctx := context.Background()
	if err := s.Write(ctx, func(tx *Tx) error {
		for _, handle := range []string{"alpha", "beta"} {
			id, err := tx.UpsertProgram(ctx, "fake", platform.Program{Handle: handle, Name: handle, State: "open"})
			if err != nil {
				return err
			}
			ids[handle] = id
			for i, identifier := range []string{"shared.example.net", "https://api.example.net/v2", "*.wild.example.net"} {
				kind := scope.AssetDomain
				if i == 1 {
					kind = scope.AssetURL
				}
				if i == 2 {
					kind = scope.AssetWildcard
				}
				entry, err := tx.InsertEntry(ctx, id, identifier, identifier, platform.ScopeEntry{InScope: true, AssetType: kind, Identifier: identifier}, true)
				if err != nil {
					return err
				}
				var targets []scope.Target
				switch i {
				case 0:
					targets = []scope.Target{{Kind: "domain", Value: identifier, Host: identifier}}
				case 1:
					targets = []scope.Target{{Kind: "url", Value: identifier, Host: "api.example.net"}}
				case 2:
					targets = []scope.Target{{Kind: "wildcard", Value: identifier, Host: "wild.example.net"}}
				}
				if err := tx.ReplaceTargets(ctx, entry, targets); err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return ids
}

func TestScanSelectionBeforeLimitAndProgramAttribution(t *testing.T) {
	s := newTestStore(t, nil)
	ids := seedSelectedScan(t, s)
	ctx := context.Background()
	// Flood the oldest global backlog before the requested new beta target.
	if err := s.Write(ctx, func(tx *Tx) error {
		for i := 0; i < 40; i++ {
			name := fmt.Sprintf("unrelated-%d.example.com", i)
			if _, err := tx.InsertEntry(ctx, ids["alpha"], name, name, platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: name}, false); err != nil {
				return err
			}
		}
		_, err := tx.InsertEntry(ctx, ids["beta"], "last", "last", platform.ScopeEntry{InScope: true, AssetType: "domain", Identifier: "last.example.com"}, false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"shared.example.net", "last.example.com", "api.example.net", "wild.example.net"} {
		rows, err := s.ScanSelectedCandidates(ctx, nil, 1, ScanSelection{Program: "fake/beta", Targets: []string{target}})
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: rows=%v err=%v", target, rows, err)
		}
		if rows[0].Handle != "beta" {
			t.Fatalf("selected beta, got %+v", rows[0])
		}
		if target == "api.example.net" && rows[0].Target != "https://api.example.net/v2" {
			t.Fatal("URL host did not resolve to its scope entry")
		}
		if target == "wild.example.net" && rows[0].Target != "*.wild.example.net" {
			t.Fatal("wildcard host did not resolve to its scope entry")
		}
	}
	rows, err := s.ScanSelectedCandidates(ctx, nil, 1, ScanSelection{Program: "fake/missing"})
	if err != nil || len(rows) != 0 {
		t.Fatalf("missing program expanded to %v (%v)", rows, err)
	}
	rows, err = s.ScanSelectedCandidates(ctx, nil, 1, ScanSelection{Program: "fake/beta", Targets: []string{"api.example.net"}, ExactTargets: true})
	if err != nil || len(rows) != 0 {
		t.Fatalf("an exact preview was broadened by a host alias: %v (%v)", rows, err)
	}
}

func TestScanSelectionRechecksCurrentEligibility(t *testing.T) {
	for _, condition := range []string{"ignored=1", "state='paused'", "removed_at='2026-01-01T00:00:00Z'", "invite_pending=1", "scope_unavailable_at='2026-01-01T00:00:00Z'", "test_no_automation=1"} {
		t.Run(condition, func(t *testing.T) {
			s := newTestStore(t, nil)
			ids := seedSelectedScan(t, s)
			ctx := context.Background()
			// condition is a constant from this test table, never user input.
			if _, err := s.db.W.ExecContext(ctx, "UPDATE programs SET "+condition+" WHERE id=?", ids["alpha"]); err != nil {
				t.Fatal(err)
			}
			rows, err := s.ScanSelectedCandidates(ctx, nil, 20, ScanSelection{Program: "fake/alpha", Targets: []string{"shared.example.net"}})
			if err != nil || len(rows) != 0 {
				t.Fatalf("ineligible program remains: %v (%v)", rows, err)
			}
		})
	}
	s := newTestStore(t, nil)
	ids := seedSelectedScan(t, s)
	ctx := context.Background()
	if _, err := s.db.W.ExecContext(ctx, "UPDATE scope_entries SET removed_at='2026-01-01T00:00:00Z' WHERE program_id=?", ids["alpha"]); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ScanSelectedCandidates(ctx, nil, 20, ScanSelection{Program: "fake/alpha"})
	if err != nil || len(rows) != 0 {
		t.Fatalf("removed scope remains: %v (%v)", rows, err)
	}
}

func TestScanSelectionRejectsInvalidNames(t *testing.T) {
	for _, s := range []ScanSelection{{Program: "fake"}, {Program: "/alpha"}, {Program: "fake/"}, {Program: "fake/alpha/other"}, {Program: "fake/alpha?other"}, {Program: "fake/alpha\\beta"}, {Program: "fake/.."}, {Targets: []string{""}}, {Targets: []string{"a.example\nb.example"}}, {ExactTargets: true}} {
		if s.Validate() == nil {
			t.Errorf("invalid selection accepted: %+v", s)
		}
	}
}
