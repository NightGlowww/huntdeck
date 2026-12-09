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

func TestScoreDataReadsExtendedStatsAndGuardsPartialAcceptedWindow(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	since := now.Add(-90 * 24 * time.Hour)
	s := newTestStore(t, func() time.Time { return now })
	ctx := context.Background()

	var fullID, partialID int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		fullID, err = tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "full-window", Name: "Full", State: "open", OffersBounty: true, Currency: "USD"})
		if err != nil {
			return err
		}
		partialID, err = tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "partial-window", Name: "Partial", State: "open", OffersBounty: true, Currency: "USD"})
		if err != nil {
			return err
		}
		hunters, thanked, hunters90 := 120, 95, 42
		rewarded, resolved, acceptedAll, total := 80, 90, 100, 350
		known, knownUniq := 25, 14
		avgLow, avgHigh, triage, bountyH := 250.0, 750.0, 12.5, 48.0
		return tx.RecordProgramStats(ctx, fullID, platform.ProgramStats{
			Currency:          "USD",
			Hunters:           &hunters,
			HackersThanked:    &thanked,
			Hunters90d:        &hunters90,
			RewardedReports:   &rewarded,
			ResolvedReports:   &resolved,
			AcceptedReports:   &acceptedAll,
			TotalReports:      &total,
			KnownIssues:       &known,
			KnownIssuesUnique: &knownUniq,
			AvgBountyLow:      &avgLow,
			AvgBountyHigh:     &avgHigh,
			TriageHours:       &triage,
			BountyHours:       &bountyH,
		})
	}); err != nil {
		t.Fatal(err)
	}

	fullSince := ts(since.Add(-24 * time.Hour))
	partialSince := ts(since.Add(30 * 24 * time.Hour))
	accAt := ts(now.Add(-5 * 24 * time.Hour))
	scoreExec(t, s, `UPDATE programs SET accepted_since='`+fullSince+`', accepted_synced_at='`+ts(now)+`' WHERE id=`+itoa64(fullID))
	scoreExec(t, s, `UPDATE programs SET accepted_since='`+partialSince+`', accepted_synced_at='`+ts(now)+`' WHERE id=`+itoa64(partialID))
	// Full-window program: 2 payable reports ($500, $300), 1 priority-5 informational report, 1 before_window=1 report.
	if _, err := s.db.W.ExecContext(ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,priority,bounty,before_window,first_seen_at,updated_at) VALUES
		(?,?,?,?,?,?,?,?),
		(?,?,?,?,?,?,?,?),
		(?,?,?,?,?,?,?,?),
		(?,?,?,?,?,?,?,?)`,
		fullID, "r1", accAt, 2, 500.0, 0, accAt, accAt,
		fullID, "r2", accAt, nil, 300.0, 0, accAt, accAt,
		fullID, "r3", accAt, 5, nil, 0, accAt, accAt,
		fullID, "r4-old", accAt, 2, 999.0, 1, accAt, accAt,
	); err != nil {
		t.Fatal(err)
	}
	// Partial-window program: accepted_since is after since, so 90d aggregates must stay nil.
	if _, err := s.db.W.ExecContext(ctx, `INSERT INTO accepted_reports(program_id,report_id,accepted_at,priority,bounty,before_window,first_seen_at,updated_at) VALUES
		(?,?,?,?,?,?,?,?)`,
		partialID, "p1", accAt, 2, 400.0, 0, accAt, accAt,
	); err != nil {
		t.Fatal(err)
	}

	d, err := s.ScoreData(ctx, since)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[int64]ScoreProgram{}
	for _, p := range d.Programs {
		byID[p.ID] = p
	}
	full := byID[fullID]
	if full.Hunters == nil || *full.Hunters != 120 || full.HackersThanked == nil || *full.HackersThanked != 95 ||
		full.Hunters90d == nil || *full.Hunters90d != 42 || full.RewardedReports == nil || *full.RewardedReports != 80 ||
		full.ResolvedReports == nil || *full.ResolvedReports != 90 || full.AcceptedTotal == nil || *full.AcceptedTotal != 100 ||
		full.TotalReports == nil || *full.TotalReports != 350 || full.KnownIssues == nil || *full.KnownIssues != 25 ||
		full.KnownIssuesUnique == nil || *full.KnownIssuesUnique != 14 || full.AvgBountyLow == nil || *full.AvgBountyLow != 250 ||
		full.TriageHours == nil || *full.TriageHours != 12.5 || full.BountyHours == nil || *full.BountyHours != 48 {
		t.Errorf("extended stats not scanned accurately: %+v", full)
	}
	if full.Accepted90d == nil || *full.Accepted90d != 3 {
		t.Errorf("full window Accepted90d = %v, want 3", full.Accepted90d)
	}
	if full.PayableAccepted90d == nil || *full.PayableAccepted90d != 2 {
		t.Errorf("full window PayableAccepted90d = %v, want 2", full.PayableAccepted90d)
	}
	if full.ShownBounties90d == nil || *full.ShownBounties90d != 800 {
		t.Errorf("full window ShownBounties90d = %v, want 800", full.ShownBounties90d)
	}

	partial := byID[partialID]
	if partial.Accepted90d != nil || partial.PayableAccepted90d != nil || partial.ShownBounties90d != nil {
		t.Errorf("partial accepted_since masqueraded as full 90d counts: acc=%v payAcc=%v shown=%v",
			partial.Accepted90d, partial.PayableAccepted90d, partial.ShownBounties90d)
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
