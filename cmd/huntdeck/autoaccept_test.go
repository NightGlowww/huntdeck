package main

import (
	"context"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/scheduler"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/syncer"
)

// Invitations are accepted as they come only where the platform is set to:
// each pending one, not an ignored program's; one the platform refuses
// waits before it's tried again.
func TestAutoAcceptInvites(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, _ := db.Migrations()
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migs, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, nil)
	sync := syncer.New(st, log, 2)

	f := fake.New()
	priv := func(h string) platform.Program {
		return platform.Program{Handle: h, Name: h, URL: "https://example.com/" + h, State: "open", Private: true}
	}
	f.SetPrograms(priv("globex"), priv("initech"), priv("hooli"), priv("umbrella"))
	at := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	f.SetInvites(nil, platform.Invite{Handle: "globex", InvitedAt: at}, platform.Invite{Handle: "initech", InvitedAt: at},
		platform.Invite{Handle: "hooli", InvitedAt: at})
	p := fake.Inviting{Platform: f}
	if _, err := sync.Poll(ctx, p, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	hooli, err := st.Program(ctx, "fake", "hooli")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetIgnored(ctx, hooli.ID, true); err != nil {
		t.Fatal(err)
	}
	// initech's invitation is gone on the platform (expired): accepting it fails.
	f.SetInvites(nil, platform.Invite{Handle: "globex", InvitedAt: at}, platform.Invite{Handle: "hooli", InvitedAt: at})

	sched, err := scheduler.NewSchedule(ctx, st, map[string]scheduler.Settings{"fake": {Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	b := &backgroundPoller{ctx: ctx, log: log, store: st, syncer: sync, sched: sched,
		platforms: []configured{{Platform: p, concurrency: 1}}}
	failed := map[string]time.Time{}

	// Not set to: nothing accepted.
	if !b.autoAcceptOnce(failed) || len(f.AcceptedInvites()) != 0 {
		t.Fatalf("accepted without being set to: %v", f.AcceptedInvites())
	}
	b.platforms[0].autoAccept = true
	if !b.autoAcceptOnce(failed) {
		t.Fatal("pass stopped")
	}
	b.wg.Wait() // the refresh after accepting
	if got := f.AcceptedInvites(); !slices.Equal(got, []string{"globex"}) {
		t.Errorf("accepted %v, want globex only (hooli is ignored, initech's is gone)", got)
	}
	if g, _ := st.Program(ctx, "fake", "globex"); g.InvitePending || g.JoinedAt == nil {
		t.Errorf("globex after accepting: pending %v, joined %v", g.InvitePending, g.JoinedAt)
	}
	if _, ok := failed["fake/initech"]; !ok || len(failed) != 1 {
		t.Errorf("failures remembered: %v", failed)
	}
	// initech isn't tried again yet; a later invitation is accepted.
	f.SetInvites(nil, platform.Invite{Handle: "hooli", InvitedAt: at}, platform.Invite{Handle: "umbrella", InvitedAt: at})
	if _, err := sync.Poll(ctx, p, syncer.Options{Mode: syncer.ModeQuick, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	pending, _ := st.PendingInvites(ctx, "fake")
	if !slices.Equal(pending, []string{"umbrella"}) {
		t.Errorf("pending invitations %v, want umbrella (initech left the list, hooli is ignored)", pending)
	}
	b.autoAcceptOnce(failed)
	b.wg.Wait()
	if got := f.AcceptedInvites(); !slices.Equal(got, []string{"globex", "umbrella"}) {
		t.Errorf("accepted %v", got)
	}
	// Turned off in Settings: nothing.
	if err := sched.Set(ctx, "fake", scheduler.Settings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	f.SetInvites(nil, platform.Invite{Handle: "hooli", InvitedAt: at})
	if !b.autoAcceptOnce(failed) || len(f.AcceptedInvites()) != 2 {
		t.Errorf("accepted on a platform turned off: %v", f.AcceptedInvites())
	}
}

func TestAutoAcceptTerms(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, _ := db.Migrations()
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migs, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, nil)
	sync := syncer.New(st, log, 2)

	f := fake.New()
	no, yes := false, true
	prog := func(h string, accepted *bool) platform.Program {
		return platform.Program{
			Handle: h, Name: h, URL: "https://example.com/" + h, State: "open",
			Requirements: &platform.Requirements{Terms: true, TermsAccepted: accepted},
		}
	}
	f.SetPrograms(prog("acme", &no), prog("globex", &no), prog("hooli", &no), prog("accepted", &yes))
	for _, h := range []string{"acme", "globex", "hooli", "accepted"} {
		f.SetScope(h, platform.ScopeEntry{PlatformID: h + "-1", Identifier: h + ".example.com", AssetType: "domain", InScope: true})
	}
	f.FailTerms("globex", context.DeadlineExceeded)
	p := fake.Inviting{Platform: f}
	if _, err := sync.Poll(ctx, p, syncer.Options{Mode: syncer.ModeFull, Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	hooli, err := st.Program(ctx, "fake", "hooli")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetIgnored(ctx, hooli.ID, true); err != nil {
		t.Fatal(err)
	}

	sched, err := scheduler.NewSchedule(ctx, st, map[string]scheduler.Settings{"fake": {Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	b := &backgroundPoller{ctx: ctx, log: log, store: st, syncer: sync, sched: sched,
		platforms: []configured{{Platform: p, concurrency: 1}}}
	failed := map[string]time.Time{}

	// Explicitly disabled: nothing accepted.
	if err := st.SetAutoAcceptTermsEnabled(ctx, "fake", false); err != nil {
		t.Fatal(err)
	}
	if !b.autoAcceptTermsOnce(failed) || len(f.AcceptedTerms()) != 0 {
		t.Fatalf("accepted with toggle off: %v", f.AcceptedTerms())
	}

	// Resetting to default (unset) behaves as enabled, and re-enabling explicitly accepts acme
	// (hooli ignored, accepted done, globex failed -> backed off).
	if err := st.Write(ctx, func(tx *store.Tx) error { return tx.DeleteSetting(ctx, "auto_accept_terms.fake") }); err != nil {
		t.Fatal(err)
	}
	if !b.autoAcceptTermsOnce(failed) {
		t.Fatal("pass stopped")
	}
	if got := f.AcceptedTerms(); !slices.Equal(got, []string{"acme"}) {
		t.Errorf("accepted by default = %v, want [acme]", got)
	}
	if a, _ := st.Program(ctx, "fake", "acme"); a.Requirements.TermsAccepted == nil || !*a.Requirements.TermsAccepted {
		t.Errorf("acme TermsAccepted not updated: %+v", a.Requirements)
	}
	if _, ok := failed["fake/globex"]; !ok || len(failed) != 1 {
		t.Errorf("failed backoff map = %v", failed)
	}

	// Clearing failure backoff on a disabled platform must not accept anything.
	failed = map[string]time.Time{}
	f.FailTerms("globex", nil)
	if err := st.SetAutoAcceptTermsEnabled(ctx, "fake", true); err != nil {
		t.Fatal(err)
	}
	if err := sched.Set(ctx, "fake", scheduler.Settings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if !b.autoAcceptTermsOnce(failed) || len(f.AcceptedTerms()) != 1 {
		t.Errorf("accepted while platform disabled: %v", f.AcceptedTerms())
	}
}
