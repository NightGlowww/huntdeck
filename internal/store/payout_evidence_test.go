package store

import (
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestPaymentsFor(t *testing.T) {
	ctx := t.Context()
	s := newTestStore(t, nil)
	day := time.Date(2026, 9, 8, 12, 0, 0, 0, time.UTC)
	award := day.Add(-48 * time.Hour)
	amount := 120.5
	var first, second int64
	if err := s.Write(ctx, func(tx *Tx) error {
		var err error
		first, err = tx.UpsertProgram(ctx, "hackerone", platform.Program{Handle: "one", State: "open", Currency: "USD"})
		if err != nil {
			return err
		}
		second, err = tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "two", State: "open", Currency: "EUR"})
		if err != nil {
			return err
		}
		if _, err := tx.SaveDisclosure(ctx, first, platform.Disclosure{ID: "public", Severity: "medium", DisclosedAt: day}); err != nil {
			return err
		}
		_, err = tx.SaveAccepted(ctx, second, platform.AcceptedReport{ID: "public", Priority: 3, AcceptedAt: day, Bounty: &amount})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	prior, err := s.PaymentsFor(ctx, []int64{second, first})
	if err != nil || prior[first].PaidReports != 0 || prior[second].PaidReports != 1 {
		t.Fatalf("before timeline: %+v %v", prior, err)
	}
	due, err := s.TimelinesDue(ctx, "hackerone", 2)
	if err != nil || len(due) != 1 {
		t.Fatalf("due: %v %v", due, err)
	}
	if err := s.Write(ctx, func(tx *Tx) error {
		return tx.SaveTimeline(ctx, due[0].RowID, platform.Timeline{BountyAt: &award, ResolvedAt: &day, Bounties: 2})
	}); err != nil {
		t.Fatal(err)
	}
	p, err := s.PaymentsFor(ctx, []int64{first})
	if err != nil || len(p) != 1 || p[first].LastPaidAt == nil || !p[first].LastPaidAt.Equal(award) {
		t.Fatalf("dated award: %+v %v", p, err)
	}
	if got := p[first].BySeverity["medium"]; got.PaidReports != 1 || got.AmountsShown != 0 {
		t.Errorf("hidden bonus: %+v", got)
	}
	p, err = s.PaymentsFor(ctx, []int64{second, first})
	if err != nil || len(p) != 2 || p[second].LastPaidAt != nil || p[first].LastPaidAt == nil || !p[first].LastPaidAt.Equal(award) {
		t.Fatalf("acceptance is not an award date: %+v %v", p, err)
	}
	if got := p[second].BySeverity["medium"]; got.PaidReports != 1 || got.AmountsShown != 1 || got.Max != amount {
		t.Errorf("P3: %+v", got)
	}
}
