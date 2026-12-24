package testcreds

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/fake"
	"github.com/mdpsec/huntdeck/internal/store"
)

func openTestDB(t testing.TB) *db.DB {
	t.Helper()
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migs, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	return d
}

// credPlatform is the fake platform handing out test credentials.
type credPlatform struct {
	*fake.Platform
	mu      sync.Mutex
	entries map[string]platform.TestCredential // by scope ID: what a read returns
	reads   int
	claims  []string
	asks    []string // "scope ID: answer"
	fail    error
}

func (p *credPlatform) TestCredentials(context.Context, string, []string) ([]platform.TestCredential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads++
	if p.fail != nil {
		return nil, p.fail
	}
	var out []platform.TestCredential
	for _, tc := range p.entries {
		tc.Values = maps.Clone(tc.Values)
		out = append(out, tc)
	}
	return out, nil
}

func (p *credPlatform) ClaimTestCredential(_ context.Context, _, scopeID string) (platform.TestCredential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims = append(p.claims, scopeID)
	tc := p.entries[scopeID]
	if tc.Available == nil || *tc.Available == 0 {
		return platform.TestCredential{}, platform.ErrNoneLeft
	}
	n := *tc.Available - 1
	tc.Available, tc.Held, tc.ID = &n, true, "c-"+scopeID
	tc.Values = map[string]string{"username": "new@example.com", "password": "new-pw"}
	p.entries[scopeID] = tc
	return tc, nil
}

func (p *credPlatform) AskTestCredentials(_ context.Context, _, scopeID, answer string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asks = append(p.asks, scopeID+": "+answer)
	tc := p.entries[scopeID]
	tc.Asked = true
	p.entries[scopeID] = tc
	return nil
}

func (p *credPlatform) TestCredentialAliases(handle string, _ time.Time) []string {
	return []string{"me+" + handle + "-a@example.com", "me+" + handle + "-b@example.com"}
}

// noneLeftPlatform's pool says it has sets, but a claim finds none.
type noneLeftPlatform struct{ *credPlatform }

func (p noneLeftPlatform) ClaimTestCredential(_ context.Context, _, scopeID string) (platform.TestCredential, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims = append(p.claims, scopeID)
	return platform.TestCredential{}, platform.ErrNoneLeft
}

func ptr(n int) *int { return &n }

type env struct {
	k   *Keeper
	p   *credPlatform
	st  *store.Store
	now time.Time
}

// newEnv has programs acme (whose stats list scope entries 101 and 102
// as handing out credentials) and globex, and a fake platform reading
// entries (by default: a set held for 101, none left for 102).
func newEnv(t *testing.T, entries map[string]platform.TestCredential) *env {
	t.Helper()
	e := &env{now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	e.st = store.New(openTestDB(t), func() time.Time { return e.now })
	ctx := context.Background()
	err := e.st.Write(ctx, func(tx *store.Tx) error {
		for _, h := range []string{"acme", "globex"} {
			id, err := tx.UpsertProgram(ctx, "fake", platform.Program{Handle: h, Name: strings.ToUpper(h), URL: "https://example.com/" + h, State: "open"})
			if err != nil {
				return err
			}
			if h == "acme" {
				var s platform.ProgramStats
				s.Profile.CredentialScopes = []string{"101", "102"}
				if err := tx.RecordProgramStats(ctx, id, s); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if entries == nil {
		entries = map[string]platform.TestCredential{
			"101": {ScopeID: "101", Scope: "https://app.example.com", Offered: true, Held: true, ID: "c-101", Available: ptr(0),
				Values: map[string]string{"username1": "hunter@example.com", "password1": "pw-1", "tenant": "t-42"}, Details: "Reset nightly."},
			"102": {ScopeID: "102", Scope: "https://admin.example.com", Offered: true, Available: ptr(0)},
		}
	}
	e.p = &credPlatform{Platform: fake.New(), entries: entries}
	e.k = New(e.st, slog.New(slog.DiscardHandler), Options{KeyPath: filepath.Join(t.TempDir(), "secret.key"),
		Platforms: func(name string) platform.Platform {
			if name == "fake" {
				return e.p
			}
			return nil
		}})
	e.k.now = func() time.Time { return e.now }
	return e
}

func find(t *testing.T, v View, scopeID string) Credential {
	t.Helper()
	for _, c := range v.Credentials {
		if c.ScopeID == scopeID {
			return c
		}
	}
	t.Fatalf("no scope %s in %+v", scopeID, v)
	return Credential{}
}

func TestReadSealAndServe(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	v, err := e.k.Get(ctx, "fake", "acme", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Supported || len(v.Credentials) != 2 || v.FetchedAt == nil || e.p.reads != 1 {
		t.Fatalf("first read: %+v (%d reads)", v, e.p.reads)
	}
	if c := find(t, v, "101"); c.Username != "hunter@example.com" || c.Password != "pw-1" || c.Values["tenant"] != "t-42" ||
		c.Details != "Reset nightly." || c.Status != StatusHeld {
		t.Errorf("held set: %+v", c)
	}
	if c := find(t, v, "102"); c.Status != StatusNoneLeft || c.Accounts != nil {
		t.Errorf("empty pool: status %s, accounts %v", c.Status, c.Accounts)
	}
	// The set read as a login: username1 and password1, the tenant with them.
	if a := find(t, v, "101").Accounts; len(a) != 1 || !a[0].Parsed || a[0].Username != "hunter@example.com" || a[0].Password != "pw-1" ||
		a[0].Extra["tenant"] != "t-42" {
		t.Errorf("accounts: %+v", a)
	}
	// Sealed at rest.
	rows, _, err := e.st.TestCredentials(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if strings.Contains(r.Sealed, "pw-1") || strings.Contains(r.Sealed, "hunter@") {
			t.Errorf("stored in plain text: %q", r.Sealed)
		}
	}
	// Fresh: served from the store. Stale or asked: read again.
	e.now = e.now.Add(time.Hour)
	if _, err := e.k.Get(ctx, "fake", "acme", false, false); err != nil || e.p.reads != 1 {
		t.Errorf("fresh read asked the platform: %d reads, %v", e.p.reads, err)
	}
	if _, err := e.k.Get(ctx, "fake", "acme", true, false); err != nil || e.p.reads != 2 {
		t.Errorf("refresh didn't ask the platform: %d reads, %v", e.p.reads, err)
	}
	e.now = e.now.Add(FreshFor)
	if _, err := e.k.Get(ctx, "fake", "acme", false, false); err != nil || e.p.reads != 3 {
		t.Errorf("stale read didn't ask the platform: %d reads, %v", e.p.reads, err)
	}
	// A program not known to offer any isn't read, unless refreshed or asked.
	if v, err := e.k.Get(ctx, "fake", "globex", false, false); err != nil || len(v.Credentials) != 0 || e.p.reads != 3 {
		t.Errorf("globex: %+v, %v (%d reads)", v, err, e.p.reads)
	}
	if _, err := e.k.Get(ctx, "fake", "nope", false, false); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown program: %v", err)
	}
	// Another key can't open them: an error, never garbage.
	other := New(e.st, e.k.log, Options{KeyPath: filepath.Join(t.TempDir(), "other.key"), Platforms: e.k.opts.Platforms})
	other.now = e.k.now
	if _, err := other.seal(0, "x", sealed{}); err != nil { // makes its key
		t.Fatal(err)
	}
	if _, err := other.Get(ctx, "fake", "acme", false, false); !errors.Is(err, ErrSealed) {
		t.Errorf("opened with another key: %v", err)
	}
}

func TestRotationAndRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	if _, err := e.k.Get(ctx, "fake", "acme", false, false); err != nil {
		t.Fatal(err)
	}
	// The same values again: not changed.
	e.now = e.now.Add(time.Hour)
	v, err := e.k.Get(ctx, "fake", "acme", true, false)
	if err != nil || find(t, v, "101").ChangedAt != nil {
		t.Fatalf("unchanged set marked changed: %+v, %v", find(t, v, "101"), err)
	}
	// Rotated.
	e.now = e.now.Add(time.Hour)
	tc := e.p.entries["101"]
	tc.Values = map[string]string{"username1": "hunter@example.com", "password1": "pw-2", "tenant": "t-42"}
	e.p.entries["101"] = tc
	v, err = e.k.Get(ctx, "fake", "acme", true, false)
	if c := find(t, v, "101"); err != nil || c.ChangedAt == nil || !c.ChangedAt.Equal(e.now) || c.Password != "pw-2" {
		t.Errorf("rotation: %+v, %v", c, err)
	}
	// Revoked: still shown, marked.
	e.now = e.now.Add(time.Hour)
	tc.Revoked = true
	e.p.entries["101"] = tc
	v, _ = e.k.Get(ctx, "fake", "acme", true, false)
	if c := find(t, v, "101"); !c.Revoked || c.GoneAt == nil || !c.Held || c.Status != StatusRevoked {
		t.Errorf("revoked: %+v", c)
	}
	// Taken back: no longer held, values gone.
	e.now = e.now.Add(time.Hour)
	delete(e.p.entries, "101")
	v, _ = e.k.Get(ctx, "fake", "acme", true, false)
	if c := find(t, v, "101"); c.Held || c.Offered || c.Values != nil || c.GoneAt == nil || c.Status != StatusNotOffered {
		t.Errorf("taken back: %+v", c)
	}
	// A failed read keeps the last one and says why.
	e.now = e.now.Add(time.Hour)
	e.p.fail = errors.New("fake: HTTP 503")
	v, err = e.k.Get(ctx, "fake", "acme", true, false)
	if err != nil || !strings.Contains(v.Error, "HTTP 503") || len(v.Credentials) != 2 {
		t.Errorf("failed read: %+v, %v", v, err)
	}
}

// Asking: a pool with sets left is claimed from, an inquiry about who you
// are is answered with two aliases, one asking for more is left for you,
// and a set is requested where none are left; each once, then read again.
func TestAskByTheRules(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string]platform.TestCredential{
		"101": {ScopeID: "101", Scope: "https://app.example.com", Offered: true, Available: ptr(3)},
		"102": {ScopeID: "102", Scope: "https://held.example.com", Offered: true, Available: ptr(5), Held: true, ID: "c-102",
			Values: map[string]string{"username": "x@example.com"}},
		"103": {ScopeID: "103", Scope: "https://ask.example.com", Offered: true, Available: ptr(0), InquiryID: "q-103",
			Inquiry: "Which HackerOne email alias should we invite?"},
		"104": {ScopeID: "104", Scope: "https://phone.example.com", Offered: true, Available: ptr(0), InquiryID: "q-104",
			Inquiry: "Send your email and phone number for SMS verification."},
		platform.ProgramWide: {ScopeID: platform.ProgramWide, Scope: "(whole program)", Offered: true, Available: ptr(0), Requestable: true},
	})
	ctx := context.Background()
	// Reading without asking sends nothing.
	if _, err := e.k.Get(ctx, "fake", "acme", true, false); err != nil || len(e.p.claims)+len(e.p.asks) != 0 {
		t.Fatalf("a plain read asked: %v %v %q", err, e.p.claims, e.p.asks)
	}
	reads := e.p.reads
	v, err := e.k.Get(ctx, "fake", "acme", false, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(e.p.claims, ",") != "101" {
		t.Errorf("claims %v, want only 101 (102 is held)", e.p.claims)
	}
	sort.Strings(e.p.asks)
	if len(e.p.asks) != 2 || !strings.HasPrefix(e.p.asks[0], "103: Could I have two accounts") ||
		!strings.Contains(e.p.asks[0], "me+acme-a@example.com") || !strings.Contains(e.p.asks[0], "me+acme-b@example.com") ||
		e.p.asks[1] != "program: " {
		t.Errorf("asks %q", e.p.asks)
	}
	if e.p.reads != reads+2 {
		t.Errorf("%d reads to ask, want 2 (what's there now, then what came back)", e.p.reads-reads)
	}
	got := map[string]string{}
	for _, a := range v.Actions {
		got[a.ScopeID] = a.Action
	}
	want := map[string]string{"101": ActionClaimed, "103": ActionAnswered, "104": ActionNeedsManual, platform.ProgramWide: ActionRequested}
	if !maps.Equal(got, want) {
		t.Errorf("actions %v, want %v", got, want)
	}
	for id, st := range map[string]string{"101": StatusHeld, "102": StatusHeld, "103": StatusPending, "104": StatusNeedsManual, platform.ProgramWide: StatusPending} {
		if c := find(t, v, id); c.Status != st {
			t.Errorf("%s: status %s, want %s (%+v)", id, c.Status, st, c)
		}
	}
	if c := find(t, v, "101"); c.Username != "new@example.com" || c.Action != ActionClaimed || c.ActionAt == nil {
		t.Errorf("claimed set: %+v", c)
	}
	if c := find(t, v, "103"); !strings.Contains(c.AskedWith, "me+acme-a@example.com") || c.AskedAt == nil {
		t.Errorf("answered inquiry: %+v", c)
	}
	if c := find(t, v, "104"); !strings.Contains(c.ActionNote, "phone") {
		t.Errorf("needs manual: %q", c.ActionNote)
	}
	// Asked once: asking again sends nothing.
	e.now = e.now.Add(7 * time.Hour)
	v, err = e.k.Get(ctx, "fake", "acme", true, true)
	if err != nil || len(e.p.claims) != 1 || len(e.p.asks) != 2 || len(v.Actions) != 0 {
		t.Errorf("asked again: %v %v %q %+v", err, e.p.claims, e.p.asks, v.Actions)
	}
}

// A claim that finds the pool empty isn't tried again for a day.
func TestEmptyPoolBacksOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string]platform.TestCredential{
		"101": {ScopeID: "101", Scope: "https://app.example.com", Offered: true, Available: ptr(1)},
	})
	np := noneLeftPlatform{e.p}
	e.k.opts.Platforms = func(string) platform.Platform { return np }
	ctx := context.Background()
	claims := func() int {
		e.p.mu.Lock()
		defer e.p.mu.Unlock()
		return len(e.p.claims)
	}
	v, err := e.k.Get(ctx, "fake", "acme", true, true)
	if err != nil || len(v.Actions) != 1 || v.Actions[0].Action != ActionNoneLeft {
		t.Fatalf("empty pool: %+v, %v", v.Actions, err)
	}
	// Not again within the day, however often it's read and asked.
	for range 3 {
		e.now = e.now.Add(time.Hour)
		if v, _ := e.k.Get(ctx, "fake", "acme", true, true); len(v.Actions) != 0 || claims() != 1 {
			t.Fatalf("claimed again within the day: %+v (%d claims)", v.Actions, claims())
		}
	}
	// Once a day for the week: 7 tries in all.
	start := e.now.Add(-3 * time.Hour)
	for day := 1; day < 7; day++ {
		e.now = start.Add(time.Duration(day) * 24 * time.Hour)
		if v, _ := e.k.Get(ctx, "fake", "acme", true, true); len(v.Actions) != 1 || claims() != day+1 {
			t.Fatalf("day %d: %+v (%d claims)", day, v.Actions, claims())
		}
	}
	// A week on: it stops asking, says so, and stays stopped.
	e.now = start.Add(7 * 24 * time.Hour)
	v, _ = e.k.Get(ctx, "fake", "acme", true, true)
	if len(v.Actions) != 1 || v.Actions[0].Action != ActionGaveUp || claims() != 7 || !strings.Contains(v.Actions[0].Note, "7 daily tries") {
		t.Fatalf("a week on: %+v (%d claims)", v.Actions, claims())
	}
	if c := find(t, v, "101"); c.Status != StatusGaveUp || c.GaveUpAt == nil || c.Tries != 7 {
		t.Errorf("gave up: %+v", c)
	}
	for day := 8; day < 12; day++ {
		e.now = start.Add(time.Duration(day) * 24 * time.Hour)
		if v, _ := e.k.Get(ctx, "fake", "acme", true, true); len(v.Actions) != 0 || claims() != 7 {
			t.Fatalf("day %d after giving up: %+v (%d claims)", day, v.Actions, claims())
		}
	}
	// Check now tries once more, and stays stopped when that fails too.
	if v, err := e.k.Check(ctx, "fake", "acme"); err != nil || claims() != 8 || find(t, v, "101").Status != StatusGaveUp {
		t.Fatalf("check now: %+v, %v (%d claims)", v, err, claims())
	}
	// The platform shows more sets: it starts again.
	e.p.mu.Lock()
	tc := e.p.entries["101"]
	tc.Available = ptr(3)
	e.p.entries["101"] = tc
	e.p.mu.Unlock()
	e.now = e.now.Add(24 * time.Hour)
	v, _ = e.k.Get(ctx, "fake", "acme", true, true)
	if c := find(t, v, "101"); claims() != 9 || c.GaveUpAt != nil || c.Tries != 1 {
		t.Errorf("more sets shown: %+v (%d claims)", c, claims())
	}
}

func TestClaimWhenAsked(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	tc := e.p.entries["102"]
	tc.Available = ptr(1)
	e.p.entries["102"] = tc
	ctx := context.Background()
	// The user holds a set for 101: another isn't claimed unless asked.
	if _, err := e.k.Claim(ctx, "fake", "acme", "", false); !errors.Is(err, ErrAlreadyHeld) {
		t.Errorf("claim with a set held: %v", err)
	}
	if v, err := e.k.Claim(ctx, "fake", "acme", "https://APP.example.com", false); err != nil || v.Claimed {
		t.Errorf("claim of the held entry: %+v, %v", v, err)
	}
	if _, err := e.k.Claim(ctx, "fake", "acme", "https://nope.example.com", true); !errors.Is(err, ErrNoScope) {
		t.Errorf("claim of an unknown entry: %v", err)
	}
	if len(e.p.claims) != 0 {
		t.Fatalf("claimed: %v", e.p.claims)
	}
	v, err := e.k.Claim(ctx, "fake", "acme", "102", true)
	if err != nil || !v.Claimed || len(e.p.claims) != 1 {
		t.Fatalf("claim: %+v, %v", v, err)
	}
	if c := find(t, v, "102"); c.Username != "new@example.com" || !c.Held || c.Action != ActionClaimed {
		t.Errorf("claimed set: %+v", c)
	}
	if !find(t, v, "101").Held {
		t.Error("the claim lost the other set")
	}
	// Stored: the next read serves it.
	if v, err := e.k.Get(ctx, "fake", "acme", false, false); err != nil || !find(t, v, "102").Held {
		t.Errorf("after the claim: %+v, %v", v, err)
	}
	if _, err := e.k.Claim(ctx, "other", "acme", "", false); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unsupported platform: %v", err)
	}
}

func TestAnswerable(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		q  string
		ok bool
	}{
		{"We require you to use your HackerOne email alias.", true},
		{"What's your HackerOne username?", true},
		{"Provide your email and phone number", false},
		{"Please create an account first, then send us your email", false},
		{"Which company do you work for? Send your email.", false},
		{"What would you like to test?", false},
		{"", false},
	} {
		if ok, why := answerable(tt.q); ok != tt.ok || (!ok && why == "") {
			t.Errorf("%q: %v %q, want %v", tt.q, ok, why, tt.ok)
		}
	}
}

// The daily pass reads the programs known to hand credentials out, asks
// by the rules, and skips those read within the day.
func TestDailyPass(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string]platform.TestCredential{
		"101": {ScopeID: "101", Scope: "https://app.example.com", Offered: true, Available: ptr(1)},
	})
	targets := []passTarget{{"fake", "none"}} // only programs known to offer some: acme
	ctx := context.Background()
	if res := e.k.autoAll(ctx, targets); res.Programs != 1 || res.Read != 1 || res.Actions[ActionClaimed] != 1 {
		t.Errorf("first pass: %+v", res)
	}
	e.now = e.now.Add(time.Hour)
	if res := e.k.autoAll(ctx, targets); res.Read != 0 || e.p.reads != 2 {
		t.Errorf("second pass within the day read again: %+v (%d reads)", res, e.p.reads)
	}
	// "any": every open program, globex too.
	e.now = e.now.Add(passEvery)
	if res := e.k.autoAll(ctx, []passTarget{{"fake", "any"}}); res.Programs != 2 || res.Read != 2 {
		t.Errorf("pass over every program: %+v", res)
	}
	// Quiet a week on (nothing new, nothing asked): read weekly, not daily.
	// Both programs now hold credentials HuntDeck read, so both are passed.
	e.now = e.now.Add(quietFor)
	if res := e.k.autoAll(ctx, targets); res.Read != 2 || res.Quiet != 0 {
		t.Errorf("first pass once quiet: %+v", res)
	}
	for day := 1; day < 7; day++ {
		e.now = e.now.Add(24 * time.Hour)
		if res := e.k.autoAll(ctx, targets); res.Read != 0 || res.Quiet != 2 {
			t.Errorf("quiet, day %d: %+v", day, res)
		}
	}
	e.now = e.now.Add(24 * time.Hour)
	if res := e.k.autoAll(ctx, targets); res.Read != 2 {
		t.Errorf("quiet, a week on: %+v", res)
	}
	// A platform turned off is skipped.
	e.k.opts.Enabled = func(string) bool { return false }
	e.now = e.now.Add(passEvery)
	if res := e.k.autoAll(ctx, targets); res.Programs != 0 {
		t.Errorf("pass over a platform turned off: %+v", res)
	}
}

func TestOnCredentialReady(t *testing.T) {
	t.Parallel()
	type event struct {
		platform, handle, name, url, scopeID, password string
		hasDeadline                                    bool
	}
	var mu sync.Mutex
	var events []event
	shouldPanic := false

	e := newEnv(t, map[string]platform.TestCredential{
		"101": {
			ScopeID: "101", Scope: "https://app.example.com", Offered: true, Held: true, ID: "c-101",
			Values: map[string]string{"username": "hunter@example.com", "password": "pw-1"},
		},
		"102": {
			ScopeID: "102", Scope: "https://empty.example.com", Offered: true, Held: true, ID: "c-102",
			Values: map[string]string{},
		},
	})
	e.k.onReady = func(ctx context.Context, platformName, handle, programName, programURL string, cred Credential) {
		_, hasDeadline := ctx.Deadline()
		mu.Lock()
		events = append(events, event{
			platform:    platformName,
			handle:      handle,
			name:        programName,
			url:         programURL,
			scopeID:     cred.ScopeID,
			password:    cred.Password,
			hasDeadline: hasDeadline,
		})
		p := shouldPanic
		mu.Unlock()
		if p {
			panic("callback boom pw-2")
		}
	}

	ctx := context.Background()
	// First read: newly held 101 fires once; 102 has empty values so it is skipped.
	if _, err := e.k.Get(ctx, "fake", "acme", false, false); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].platform != "fake" || events[0].handle != "acme" ||
		events[0].name != "ACME" || events[0].url != "https://example.com/acme" ||
		events[0].scopeID != "101" || events[0].password != "pw-1" || !events[0].hasDeadline {
		t.Fatalf("unexpected first events: %+v", events)
	}

	// Unchanged subsequent read: must NOT fire again.
	e.now = e.now.Add(time.Hour)
	if _, err := e.k.Get(ctx, "fake", "acme", true, false); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("unchanged read fired callback: %+v", events)
	}

	// Rotation: MUST fire again, and panic must be recovered without failing save.
	mu.Lock()
	shouldPanic = true
	mu.Unlock()
	e.now = e.now.Add(time.Hour)
	tc := e.p.entries["101"]
	tc.Values = map[string]string{"username": "hunter@example.com", "password": "pw-2"}
	e.p.entries["101"] = tc
	v, err := e.k.Get(ctx, "fake", "acme", true, false)
	if err != nil {
		t.Fatalf("rotation save failed due to panicking callback: %v", err)
	}
	if find(t, v, "101").Password != "pw-2" {
		t.Fatalf("rotated password not saved: %+v", find(t, v, "101"))
	}
	if len(events) != 2 || events[1].scopeID != "101" || events[1].password != "pw-2" {
		t.Fatalf("unexpected rotation events: %+v", events)
	}
}
