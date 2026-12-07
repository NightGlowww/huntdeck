package syncer

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/store"
)

// When a program's first scope sync returns zero entries, its first populated
// fetch later is still the baseline: no fake scope_added events and undated
// entries keep added_at NULL. Once entries have been stored (even if later
// removed via --force-removals), subsequent entries are genuine additions.
func TestEmptyFirstSyncStillBaselinesFirstPopulatedScope(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.fake.SetPrograms(prog("acme", false), prog("globex", false))
	e.fake.SetScope("acme")
	e.fake.SetScope("globex", entry("g1", "old.globex.example", true))
	run1 := e.poll(ModeFull, 0)
	if run1.Status != store.RunOK {
		t.Fatalf("poll 1 status = %q (%s), want ok", run1.Status, run1.Error)
	}
	acmeInit, err := e.store.Program(ctx, "fake", "acme")
	if err != nil || acmeInit.ScopeSyncedAt == nil || len(acmeInit.Entries) != 0 {
		t.Fatalf("after empty poll 1: acme=%+v err=%v, want ScopeSyncedAt!=nil and 0 entries", acmeInit, err)
	}

	// acme had an empty scope on poll 1, so scope_synced_at is set and
	// scope_hash is the empty hash. Now acme publishes its initial scope.
	platformDate := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	dated := entry("a2", "dated.acme.example", true)
	dated.CreatedAt = &platformDate
	e.fake.SetScope("acme", entry("", "api.acme.example", true), dated)

	// globex loses its only entry via --force-removals (stored rows remain).
	e.fake.SetScope("globex")
	run := e.pollWith(Options{Mode: ModeFull, ForceRemovals: true})
	for _, c := range e.changes(run.ID) {
		if strings.HasPrefix(c, "acme ") {
			t.Errorf("first populated fetch for acme recorded change %q, want baseline silence", c)
		}
	}

	acmeDetail, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	byIdent := map[string]store.EntryView{}
	for _, en := range acmeDetail.Entries {
		byIdent[en.Identifier] = en
	}
	if en, ok := byIdent["api.acme.example"]; !ok || en.AddedAt != nil || en.AddedBound {
		t.Errorf("undated baseline entry = %+v, want AddedAt=nil AddedBound=false", en)
	}
	if en, ok := byIdent["dated.acme.example"]; !ok || en.AddedAt == nil || !en.AddedAt.Equal(platformDate) || en.AddedBound {
		t.Errorf("platform-dated baseline entry = %+v, want AddedAt=%v AddedBound=false", en, platformDate)
	}

	// Subsequent genuine addition on acme and re-population after forced removal
	// on globex must both record scope_added and set added_at.
	e.fake.SetScope("acme", entry("", "api.acme.example", true), dated, entry("", "new.acme.example", true))
	e.fake.SetScope("globex", entry("g2", "new.globex.example", true))
	run = e.poll(ModeFull, 0)
	addedTime := e.clock
	want := []string{
		"acme scope_added in_scope →new.acme.example",
		"globex scope_added in_scope →new.globex.example",
	}
	if got := e.changes(run.ID); !slices.Equal(got, want) {
		t.Errorf("changes = %q, want %q", got, want)
	}

	acmeDetail, err = e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range acmeDetail.Entries {
		if en.Identifier == "new.acme.example" {
			if en.AddedAt == nil || !en.AddedAt.Equal(addedTime) || en.AddedBound {
				t.Errorf("subsequent entry = %+v, want AddedAt=%v AddedBound=false", en, addedTime)
			}
		}
	}
}

// Rekeying an entry across keyless <-> platform ID or platform ID changes
// preserves added_at, added_bound, and first_seen_at without emitting fake
// scope_added or scope_removed events, while still recording real field edits
// and skipping ambiguous normalized identities.
func TestRekeyPreservesAddedAtWithoutFakeScopeAdded(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.fake.SetPrograms(prog("acme", false), prog("globex", false))
	e.fake.SetScope("acme", entry("", "https://base.acme.example", true))
	e.fake.SetScope("globex",
		entry("g1", "https://dup.globex.example", true),
		entry("g2", "https://dup.globex.example/", true),
	)
	e.poll(ModeFull, 0)
	baseSeen := e.clock

	// Poll 2 adds a keyless entry so it gets added_at = tAdd, first_seen_at = tAdd.
	e.fake.SetScope("acme",
		entry("", "https://base.acme.example", true),
		entry("", "https://api.acme.example", true),
	)
	run := e.poll(ModeFull, 0)
	tAdd := e.clock
	if got := e.changes(run.ID); !slices.Equal(got, []string{"acme scope_added in_scope →https://api.acme.example"}) {
		t.Fatalf("poll 2 changes = %q", got)
	}

	// Poll 3 assigns platform IDs to acme's entries (with an instruction edit on
	// the baseline entry) and swaps globex's ambiguous duplicate IDs.
	baseWithID := entry("p-base", "https://base.acme.example", true)
	baseWithID.Instruction = "read docs"
	apiWithID := entry("p-api-1", "https://api.acme.example", true)
	e.fake.SetScope("acme", baseWithID, apiWithID)
	e.fake.SetScope("globex",
		entry("g3", "https://dup.globex.example", true),
		entry("g4", "https://dup.globex.example/", true),
	)
	run = e.poll(ModeFull, 0)
	want := []string{
		"acme scope_updated instruction →read docs",
		"globex scope_added in_scope →https://dup.globex.example",
		"globex scope_added in_scope →https://dup.globex.example/",
		"globex scope_removed in_scope https://dup.globex.example/→",
		"globex scope_removed in_scope https://dup.globex.example→",
	}
	if got := e.changes(run.ID); !slices.Equal(got, want) {
		t.Errorf("poll 3 changes:\n got  %q\n want %q", got, want)
	}

	// Poll 4 changes api's platform ID again and adds a trailing slash.
	apiNewID := entry("p-api-2", "https://api.acme.example/", true)
	e.fake.SetScope("acme", baseWithID, apiNewID)
	run = e.poll(ModeFull, 0)
	wantPoll4 := []string{
		"acme scope_updated identifier https://api.acme.example→https://api.acme.example/",
	}
	if got := e.changes(run.ID); !slices.Equal(got, wantPoll4) {
		t.Errorf("poll 4 changes:\n got  %q\n want %q", got, wantPoll4)
	}

	d, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]store.EntryView{}
	for _, en := range d.Entries {
		byKey[en.Key] = en
	}
	if en, ok := byKey["p-base"]; !ok || en.RemovedAt != nil || en.AddedAt != nil || en.AddedBound || !en.FirstSeenAt.Equal(baseSeen) {
		t.Errorf("rekeyed baseline entry = %+v, want AddedAt=nil AddedBound=false FirstSeenAt=%v", en, baseSeen)
	}
	if en, ok := byKey["p-api-2"]; !ok || en.RemovedAt != nil || en.AddedAt == nil || !en.AddedAt.Equal(tAdd) || en.AddedBound || !en.FirstSeenAt.Equal(tAdd) {
		t.Errorf("rekeyed added entry = %+v, want AddedAt=%v AddedBound=false FirstSeenAt=%v", en, tAdd, tAdd)
	}
	if len(d.Entries) != 2 {
		t.Errorf("acme entry count = %d, want 2 (no duplicate rows)", len(d.Entries))
	}
}

// Signing in for the first time after an earlier public/unauthenticated complete
// listing must treat the account's pre-existing private programs as belonging to
// that account already (no program_added or joined targets), while public
// additions and later private invitations are still recorded.
func TestFirstSignInAfterPublicListingDoesNotMarkExistingPrivatesNew(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	// Poll 1: unauthenticated complete listing with only public programs.
	e.fake.SetAccount("")
	e.fake.SetPrograms(prog("acme", false))
	e.fake.SetScope("acme", entry("a1", "a.acme.example", true))
	e.poll(ModeFull, 0)

	addedPrograms := func() []string {
		t.Helper()
		all, _, err := e.store.Changes(ctx, store.ChangeFilter{Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range all {
			if c.Kind == store.ChangeProgramAdded {
				out = append(out, c.Program.Handle)
			}
		}
		slices.Sort(out)
		return out
	}

	// Poll 2: user signs in as alice, partial listing sees pre-existing private
	// globex; it must be suppressed and must not settle the account yet.
	e.fake.SetAccount("alice")
	e.fake.SetPrograms(prog("acme", false), prog("globex", true))
	e.fake.SetScope("globex", entry("g1", "a.globex.example", true))
	e.fake.FailListing(errors.New("page 2: timeout"), true)
	e.poll(ModeFull, 0)
	if got := addedPrograms(); len(got) != 0 {
		t.Errorf("partial sign-in added = %v, want none", got)
	}

	// Poll 3: complete listing as alice reveals another pre-existing private
	// program (initech) and a genuinely new public program (launch).
	e.fake.FailListing(nil, false)
	e.fake.SetPrograms(prog("acme", false), prog("globex", true), prog("initech", true), prog("launch", false))
	e.fake.SetScope("initech", entry("i1", "a.initech.example", true))
	e.fake.SetScope("launch", entry("l1", "a.launch.example", true))
	e.poll(ModeFull, 0)
	if got := strings.Join(addedPrograms(), ","); got != "launch" {
		t.Errorf("after complete sign-in, added = %q, want launch only", got)
	}

	// Poll 4: a genuine new private invite arrives for alice.
	e.fake.SetPrograms(prog("acme", false), prog("globex", true), prog("initech", true), prog("launch", false), prog("hooli", true))
	e.fake.SetScope("hooli", entry("h1", "a.hooli.example", true))
	e.poll(ModeFull, 0)
	if got := strings.Join(addedPrograms(), ","); got != "hooli,launch" {
		t.Errorf("after invite, added = %q, want hooli,launch", got)
	}

	rows, _, err := e.store.BestTargets(ctx, store.TargetFilter{AddedSince: e.clock.Add(-14 * 24 * time.Hour)}, "", 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var joinedHooli bool
	for _, r := range rows {
		if r.Joined && r.Program.Handle != "hooli" {
			t.Errorf("%s of %s marked Joined; pre-existing privates must not be", r.Value, r.Program.Handle)
		}
		if r.Joined && r.Program.Handle == "hooli" {
			joinedHooli = true
		}
	}
	if !joinedHooli {
		t.Error("genuine post-sign-in invite hooli was not marked Joined")
	}

	for _, h := range []string{"globex", "initech"} {
		d, err := e.store.Program(ctx, "fake", h)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Entries) != 1 || d.Entries[0].AddedAt != nil {
			t.Errorf("%s entries = %+v, want 1 baseline entry with AddedAt=nil", h, d.Entries)
		}
	}
}
