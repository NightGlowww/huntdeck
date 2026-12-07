package store

import (
	"context"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

func TestScoreDataRetainsEvidenceTimesAndCurrencySources(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := context.Background()
	var id int64
	listed, observed := 1000.0, 2000.0
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.UpsertProgram(ctx, "intigriti", platform.Program{Handle: "example", Name: "Example", State: "open", OffersBounty: true, Currency: "USD", BountyMax: &listed})
		if err != nil {
			return err
		}
		return tx.RecordProgramStats(ctx, id, platform.ProgramStats{Currency: "EUR", TopBountyHigh: &observed})
	}); err != nil {
		t.Fatal(err)
	}
	old := now
	now = now.Add(332 * 24 * time.Hour)
	d, err := s.ScoreData(ctx, now.Add(-90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	p := d.Programs[0]
	if p.StatsAt == nil || !p.StatsAt.Equal(old) || p.StatsSourceAt == nil || !p.StatsSourceAt.Equal(old) {
		t.Errorf("snapshot/source timestamps lost: %+v", p)
	}
	if p.Currency != "USD" || p.StatsCurrency != "EUR" {
		t.Errorf("listing and snapshot units were conflated: %q / %q", p.Currency, p.StatsCurrency)
	}
	if p.TopBounty == nil || *p.TopBounty != listed || p.StatsTopBounty == nil || *p.StatsTopBounty != observed {
		t.Errorf("static and observed maxima were conflated: %+v", p)
	}
	// An orphan source pointer must not invent an actual snapshot date.
	if _, err := s.db.W.ExecContext(ctx, "DELETE FROM program_public_stats WHERE program_id = ?", id); err != nil {
		t.Fatal(err)
	}
	d, err = s.ScoreData(ctx, now.Add(-90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if d.Programs[0].StatsAt != nil || d.Programs[0].StatsSourceAt == nil {
		t.Error("missing snapshot was treated as observed evidence")
	}
}

func TestScoreEntryNewRootUsesItsOwnDate(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := context.Background()
	entries := []struct {
		value string
		age   int
		apex  string
	}{
		{"old.example.com", 60, "example.com"}, {"new.example.com", 1, "example.com"},
		{"a.example.org", 1, "example.org"}, {"b.example.org", 1, "example.org"},
	}
	if err := s.Write(ctx, func(tx *Tx) error {
		pid, err := tx.UpsertProgram(ctx, "fake", platform.Program{Handle: "example", Name: "Example", State: "open"})
		if err != nil {
			return err
		}
		for _, e := range entries {
			at := now.Add(-time.Duration(e.age) * 24 * time.Hour)
			id, err := tx.InsertEntry(ctx, pid, e.value, e.value, platform.ScopeEntry{Identifier: e.value, AssetType: scope.AssetDomain, InScope: true, CreatedAt: &at}, false)
			if err != nil {
				return err
			}
			if err = tx.ReplaceTargets(ctx, id, []scope.Target{{Kind: scope.KindDomain, Value: e.value, Host: e.value, Apex: e.apex}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d, err := s.ScoreData(ctx, now.Add(-90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range d.Recent {
		want := e.Identifier != "new.example.com"
		if e.NewRoot != want {
			t.Errorf("%s: NewRoot=%v want %v", e.Identifier, e.NewRoot, want)
		}
		if want && (len(e.NewRoots) != 1 || e.NewRoots[0] == "") {
			t.Errorf("%s lost exact novel apex: %v", e.Identifier, e.NewRoots)
		}
	}
}

func TestHuntPicksApplyCurrentEligibilityWithoutRescoring(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := context.Background()
	var id int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.UpsertProgram(ctx, "fake", platform.Program{Handle: "example", Name: "Example", State: "open", OffersBounty: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	scoreExec(t, s, `UPDATE programs SET hunt_score=80,hunt_detail='{"score":80,"gate":""}'; INSERT INTO hunt_scores(program_id,day,score,fresh,competition,payout,response) SELECT id,'2026-11-01',50,0,0,0,0 FROM programs`)
	check := func(want int) {
		t.Helper()
		top, err := s.TopHunts(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		rising, err := s.RisingHunts(ctx, now.Add(-10*24*time.Hour), 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(top) != want || len(rising) != want {
			t.Errorf("top/rising lengths=%d/%d want %d", len(top), len(rising), want)
		}
	}
	check(1)
	for _, set := range []string{"ignored=1", "invite_pending=1", "scope_unavailable_at='2026-11-29T00:00:00Z'"} {
		scoreExec(t, s, "UPDATE programs SET ignored=0,invite_pending=0,scope_unavailable_at=NULL")
		scoreExec(t, s, "UPDATE programs SET "+set)
		check(0)
		d, err := s.ScoreData(ctx, now.Add(-90*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		p := d.Programs[0]
		if p.ID != id || !p.Ignored && !p.InvitePending && !p.ScopeUnavailable {
			t.Error("current eligibility facts did not reach scoring input")
		}
	}
}

func scoreExec(t *testing.T, s *Store, query string) {
	t.Helper()
	if _, err := s.db.W.ExecContext(context.Background(), query); err != nil {
		t.Fatal(err)
	}
}

func TestHuntPickDoesNotRelabelDifferentCurrencyAmounts(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := context.Background()
	listed, observed, avg := 1000.0, 2000.0, 500.0
	if err := s.Write(ctx, func(tx *Tx) error {
		id, err := tx.UpsertProgram(ctx, "intigriti", platform.Program{Handle: "example", Name: "Example", State: "open", OffersBounty: true, Currency: "USD", BountyMax: &listed})
		if err != nil {
			return err
		}
		return tx.RecordProgramStats(ctx, id, platform.ProgramStats{Currency: "EUR", TopBountyHigh: &observed, AvgBountyHigh: &avg})
	}); err != nil {
		t.Fatal(err)
	}
	scoreExec(t, s, `UPDATE programs SET hunt_score=80,hunt_detail='{"score":80,"gate":""}'`)
	rows, err := s.TopHunts(ctx, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("picks=%v err=%v", rows, err)
	}
	row := rows[0]
	if row.Currency != "USD" || row.TopBounty == nil || *row.TopBounty != 1000 || row.AvgBounty != nil {
		t.Errorf("different currency stats were compared/relabelled in the single-currency summary: %+v", row)
	}
}

func TestScoreDataScansTrackingProvenanceAndSyncedEmpty(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ctx := context.Background()
	var syncedID, datedID int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		syncedID, err = tx.UpsertProgram(ctx, "fake", platform.Program{Handle: "empty", Name: "Empty", State: "open"})
		if err != nil {
			return err
		}
		if err := tx.SetScopeSynced(ctx, syncedID, "h"); err != nil {
			return err
		}
		datedID, err = tx.UpsertProgram(ctx, "fake", platform.Program{Handle: "dated", Name: "Dated", State: "open"})
		if err != nil {
			return err
		}
		if err := tx.MarkScopeHistory(ctx, datedID); err != nil {
			return err
		}
		created := now.Add(-10 * 24 * time.Hour)
		_, err = tx.InsertEntry(ctx, datedID, "a.example.com", "a.example.com", platform.ScopeEntry{
			Identifier: "a.example.com", AssetType: scope.AssetDomain, InScope: true, CreatedAt: &created,
		}, false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	d, err := s.ScoreData(ctx, now.Add(-90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]ScoreProgram{}
	for _, p := range d.Programs {
		byID[p.ID] = p
	}
	empty := byID[syncedID]
	if empty.FirstSeenAt == nil || !empty.ScopeSynced || empty.ScopeHistoryAt != nil || empty.HasPlatformDates {
		t.Errorf("synced empty provenance = %+v", empty)
	}
	dated := byID[datedID]
	if dated.FirstSeenAt == nil || dated.ScopeSynced || dated.ScopeHistoryAt == nil || !dated.HasPlatformDates {
		t.Errorf("dated provenance = %+v", dated)
	}
}
