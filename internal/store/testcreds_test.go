package store

import (
	"context"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestHeldTestCredentialPrograms(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })

	var idH1Alpha, idH1Removed, idBCBeta, idBCNoSeal, idBCNotHeld int64
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		if idH1Alpha, err = tx.UpsertProgram(ctx, "hackerone", platform.Program{Handle: "alpha", Name: "Alpha", URL: "https://hackerone.com/alpha", State: "open"}); err != nil {
			return err
		}
		if idH1Removed, err = tx.UpsertProgram(ctx, "hackerone", platform.Program{Handle: "removed", Name: "Removed", URL: "https://hackerone.com/removed", State: "open"}); err != nil {
			return err
		}
		if idBCBeta, err = tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "beta", Name: "Beta", URL: "https://bugcrowd.com/beta", State: "open"}); err != nil {
			return err
		}
		if idBCNoSeal, err = tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "noseal", Name: "NoSeal", URL: "https://bugcrowd.com/noseal", State: "open"}); err != nil {
			return err
		}
		if idBCNotHeld, err = tx.UpsertProgram(ctx, "bugcrowd", platform.Program{Handle: "notheld", Name: "NotHeld", URL: "https://bugcrowd.com/notheld", State: "open"}); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.W.ExecContext(ctx, `UPDATE programs SET removed_at = ? WHERE id = ?`, ts(now), idH1Removed); err != nil {
		t.Fatal(err)
	}

	if err := s.SaveTestCredentials(ctx, idH1Alpha, []TestCredentialRow{
		{ScopeID: "1", Scope: "a.example.com", Offered: true, Held: true, Sealed: "ct1"},
		{ScopeID: "2", Scope: "b.example.com", Offered: true, Held: true, Sealed: "ct2"},
		{ScopeID: "3", Scope: "c.example.com", Offered: true, Held: false, Sealed: ""},
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTestCredentials(ctx, idH1Removed, []TestCredentialRow{
		{ScopeID: "1", Scope: "r.example.com", Offered: true, Held: true, Sealed: "ct-r"},
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTestCredentials(ctx, idBCBeta, []TestCredentialRow{
		{ScopeID: "1", Scope: "beta.example.com", Offered: true, Held: true, Sealed: "ct-b"},
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTestCredentials(ctx, idBCNoSeal, []TestCredentialRow{
		{ScopeID: "1", Scope: "ns.example.com", Offered: true, Held: true, Sealed: ""},
	}, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveTestCredentials(ctx, idBCNotHeld, []TestCredentialRow{
		{ScopeID: "1", Scope: "nh.example.com", Offered: true, Held: false, Sealed: "ct-nh"},
	}, now); err != nil {
		t.Fatal(err)
	}

	got, err := s.HeldTestCredentialPrograms(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []HeldTestCredentialProgram{
		{ProgramID: idBCBeta, Platform: "bugcrowd", Handle: "beta", Name: "Beta", URL: "https://bugcrowd.com/beta", HeldCount: 1},
		{ProgramID: idH1Alpha, Platform: "hackerone", Handle: "alpha", Name: "Alpha", URL: "https://hackerone.com/alpha", HeldCount: 2},
	}
	if len(got) != len(want) {
		t.Fatalf("HeldTestCredentialPrograms = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}
