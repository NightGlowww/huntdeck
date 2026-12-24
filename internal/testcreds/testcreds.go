// Package testcreds keeps the test credentials programs hand out: the
// accounts on a program's own systems that a platform gives a hacker for
// some scope entries (or the whole program). It reads them from the
// platform (a stored read is served for FreshFor), keeps them sealed with
// the data directory's key, and asks for them the way a hacker would:
//
//   - a pool with sets left, none held (or the user's set can be topped
//     up): claim one;
//   - an inquiry (the program's question before it makes accounts), never
//     answered: answer it once with two of the user's platform aliases,
//     when it asks only who the hacker is (email, username, handle,
//     alias); anything more (a phone, documents, a company, payment) is
//     left for the user, and says so;
//   - none left but a set can be requested (Bugcrowd): request one, once.
//
// It asks when a program's credentials are read with ask (the API, as a
// hunt starts) and in a daily pass (AutoAll) over the programs worth it,
// then reads again to see what came back. The values are secrets: they
// never go into logs, errors, seeds or a read-only copy (which has no
// Keeper); only the API endpoint made for them and the program page's
// Credentials tab show them.
package testcreds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

const (
	// FreshFor is how long a read is served before the platform is asked
	// again.
	FreshFor = 6 * time.Hour
	// retryAfter is how soon a failed read is tried again.
	retryAfter = 5 * time.Minute
	// readTimeout bounds one read, ask or claim, a sign-in to the
	// platform's website included.
	readTimeout = 2 * time.Minute
	// claimBackoff is how long a claim that found none left (or failed)
	// isn't tried again on its own: about a day (less than one, so the
	// daily pass gets to it).
	claimBackoff = 20 * time.Hour
	// giveUpAfter is how long HuntDeck keeps trying, daily, to claim a set
	// it doesn't get, before it stops asking on its own: until the
	// platform shows something new (more sets, a top-up) or the user
	// presses Check now.
	giveUpAfter = 7 * 24 * time.Hour
	// quietFor is how long a program's test credentials go without
	// anything happening before the daily pass reads it only weekly.
	quietFor = 7 * 24 * time.Hour
	// quietEvery is how often the daily pass reads a quiet program.
	quietEvery = 7*24*time.Hour - 4*time.Hour
	// requestAgain is how long after HuntDeck requested a set (and none
	// came) it requests again.
	requestAgain = 30 * 24 * time.Hour
	// passEvery is how often the daily pass reads a program.
	passEvery = 20 * time.Hour
)

// Errors a caller tells apart.
var (
	// ErrUnsupported means HuntDeck can't read the platform's test
	// credentials (or the platform isn't configured).
	ErrUnsupported = errors.New("HuntDeck can't read this platform's test credentials")
	// ErrAlreadyHeld means the user already holds a set for the program,
	// so another wasn't claimed.
	ErrAlreadyHeld = errors.New("you already hold test credentials for this program")
	// ErrNoScope means no scope entry matched the one asked for.
	ErrNoScope = errors.New("no scope entry of the program hands out test credentials by that name")
	// ErrSealed means stored values can't be opened (the data directory's
	// key changed); a refresh reads them again.
	ErrSealed = errors.New("stored test credentials can't be decrypted (the key changed); refresh to read them again")
)

// Actions recorded per entry (Credential.Action).
const (
	ActionClaimed     = "claimed"      // a set was claimed
	ActionAnswered    = "answered"     // the inquiry was answered (AskedWith)
	ActionRequested   = "requested"    // a set was requested
	ActionNoneLeft    = "none_left"    // a claim found the pool empty
	ActionNeedsManual = "needs_manual" // the inquiry asks for more than HuntDeck sends
	ActionFailed      = "failed"       // the platform refused (ActionNote says why)
	ActionGaveUp      = "gave_up"      // a week of daily claims got no set: HuntDeck stopped asking on its own
)

// Statuses (Credential.Status).
const (
	StatusHeld         = "held"           // you hold a set, values shown
	StatusHeldNoValues = "held_no_values" // a set is yours, but the platform shows no values (sent by email)
	StatusRevoked      = "revoked"        // the program revoked your set
	StatusAvailable    = "available"      // sets left to claim
	StatusPending      = "pending"        // asked (inquiry answered, request sent): waiting on the program
	StatusNeedsManual  = "needs_manual"   // the program asks for something you must send yourself
	StatusInquiry      = "inquiry"        // the program asks a question first, not answered yet
	StatusRequestable  = "requestable"    // none left; one can be requested
	StatusNoneLeft     = "none_left"      // none left to claim, nothing to ask
	StatusNotOffered   = "not_offered"    // the entry no longer hands any out
	StatusGaveUp       = "gave_up"        // sets shown as left, but a week of daily claims got none: HuntDeck stopped asking
)

// Options configure a Keeper.
type Options struct {
	// KeyPath is the data directory's secretbox key.
	KeyPath string
	// Platforms finds a configured platform's client by name (nil if none).
	Platforms func(name string) platform.Platform
	// Enabled says whether a platform may be used now (Settings can turn
	// one off); nil: all may.
	Enabled func(name string) bool
	// OnCredentialReady is called synchronously (with a 15s timeout and panic
	// recovery) after SaveTestCredentials stores a newly held or rotated set
	// with non-empty values. Failures never fail the save.
	OnCredentialReady func(ctx context.Context, platformName, handle, programName, programURL string, cred Credential)
}

// Keeper reads, keeps, claims and asks for test credentials.
type Keeper struct {
	store   *store.Store
	log     *slog.Logger
	opts    Options
	onReady func(ctx context.Context, platformName, handle, programName, programURL string, cred Credential)
	now     func() time.Time

	mu  sync.Mutex // one program's read or claim at a time: claims must never race
	box *secretbox.Box
}

// New returns a Keeper.
func New(st *store.Store, log *slog.Logger, opts Options) *Keeper {
	return &Keeper{store: st, log: log, opts: opts, onReady: opts.OnCredentialReady, now: time.Now}
}

// Credential is one scope entry's test credentials, as the API shows them.
type Credential struct {
	Scope, ScopeID string
	Offered        bool // the program hands them out for the entry now
	Held           bool // the user holds a set
	Revoked        bool // the program revoked the set
	Status         string
	Available      *int // sets left to claim; nil when the platform doesn't say
	TopUp          bool
	CredentialID   string
	// Values are the set's values as the platform names them; Username
	// and Password are copies of the first that look like them.
	Values map[string]string
	// Accounts are Values read as logins (ParseAccounts).
	Accounts           []Account
	Username, Password string
	Details            string // the program's notes on this set
	Inquiry            string // what the program asks before handing them out
	Instructions       string // the program's notes on its test credentials
	Requestable        bool
	Asked              bool
	AskedAt            *time.Time
	AskedWith          string
	Action, ActionNote string
	ActionAt           *time.Time
	// Tries counts the claims in a row that got no set; GaveUpAt is when
	// HuntDeck stopped trying on its own.
	Tries             int
	GaveUpAt          *time.Time
	ClaimedAt         *time.Time
	FirstSeenAt       time.Time
	FetchedAt         time.Time
	ChangedAt, GoneAt *time.Time
}

// View is a program's test credentials.
type View struct {
	Platform, Handle string
	Supported        bool       // HuntDeck reads this platform's test credentials
	FetchedAt        *time.Time // the last read from the platform
	// Error is why the last read failed, when it did: the credentials
	// shown are from the read before.
	Error       string
	Credentials []Credential
	// Actions are what this call did on the platform (claims, answers,
	// requests), by entry.
	Actions []Action
	// Claimed says this call claimed a set.
	Claimed bool
}

// Action is one thing a call did (or decided not to do) on the platform.
type Action struct {
	Scope, ScopeID string
	Action         string // see the Action constants
	Note           string
}

// sealed is what a set's sealed value holds.
type sealed struct {
	Values  map[string]string `json:"values"`
	Details string            `json:"details,omitempty"`
}

// Get returns a program's test credentials, read from the platform if
// refresh, or the stored read is older than FreshFor (or failed over
// retryAfter ago). A program that has never offered any isn't asked about
// unless refresh or ask. With ask, it then asks for them by the package's
// rules (claims, answers, requests) and reads again. It returns
// store.ErrNotFound for an unknown program; a failed read is View.Error
// when an earlier one is stored, and an error when none is.
func (k *Keeper) Get(ctx context.Context, platformName, handle string, refresh, ask bool) (View, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.get(ctx, platformName, handle, refresh, ask, false)
}

// Check reads a program's test credentials from the platform now and asks
// for them by the rules, trying once more where HuntDeck stopped asking or
// is waiting a day before trying again (the user pressed Check now).
func (k *Keeper) Check(ctx context.Context, platformName, handle string) (View, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.get(ctx, platformName, handle, true, true, true)
}

// Stored returns a program's test credentials as stored, without asking
// the platform anything (for a page: Get reads and asks).
func (k *Keeper) Stored(ctx context.Context, platformName, handle string) (View, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	s, err := k.load(ctx, platformName, handle)
	if err != nil {
		return View{}, err
	}
	return k.view(View{Platform: s.prog.Platform, Handle: s.prog.Handle, Supported: s.fetcher != nil}, s)
}

// Supports says whether HuntDeck reads platformName's test credentials now
// (it's configured, enabled, and its client reads them).
func (k *Keeper) Supports(platformName string) bool {
	_, ok := k.fetcher(platformName)
	return ok
}

// state is a program's stored credentials and how it reads them.
type state struct {
	prog    *store.ProgramDetail
	fetcher platform.TestCredentialFetcher
	asker   platform.TestCredentialAsker
	rows    []store.TestCredentialRow
	read    store.TestCredentialRead
	fresh   bool // rows were read from the platform in this call
}

func (k *Keeper) load(ctx context.Context, platformName, handle string) (*state, error) {
	prog, err := k.store.Program(ctx, platformName, handle)
	if err != nil {
		return nil, err
	}
	s := &state{prog: prog}
	if s.rows, s.read, err = k.store.TestCredentials(ctx, prog.ID); err != nil {
		return nil, err
	}
	s.fetcher, _ = k.fetcher(platformName)
	if s.fetcher != nil {
		s.asker, _ = s.fetcher.(platform.TestCredentialAsker)
	}
	return s, nil
}

// refresh reads s's program from the platform and saves it; on failure it
// records the error, which is returned only if nothing is stored.
func (k *Keeper) refresh(ctx context.Context, s *state) error {
	now := k.now().UTC().Truncate(time.Millisecond)
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	got, err := s.fetcher.TestCredentials(rctx, s.prog.Handle, knownScopes(s.prog, s.rows))
	if err != nil {
		msg := err.Error()
		if rerr := k.store.TestCredentialReadFailed(context.WithoutCancel(ctx), s.prog.ID, now, msg); rerr != nil {
			k.log.Warn("test credentials: read failure not recorded", "platform", s.prog.Platform, "program", s.prog.Handle, "err", rerr)
		}
		k.log.Warn("test credentials not read", "platform", s.prog.Platform, "program", s.prog.Handle, "err", err)
		s.read.FetchedAt, s.read.Error = &now, msg
		if len(s.rows) == 0 {
			return fmt.Errorf("read test credentials: %w", err)
		}
		return nil
	}
	rows, err := k.save(ctx, s.prog, s.rows, got, now, false)
	if err != nil {
		return err
	}
	s.rows, s.read, s.fresh = rows, store.TestCredentialRead{FetchedAt: &now}, true
	return nil
}

func (k *Keeper) get(ctx context.Context, platformName, handle string, refresh, ask, force bool) (View, error) {
	s, err := k.load(ctx, platformName, handle)
	if err != nil {
		return View{}, err
	}
	v := View{Platform: s.prog.Platform, Handle: s.prog.Handle}
	if s.fetcher == nil {
		return k.view(v, s)
	}
	v.Supported = true
	now := k.now().UTC()
	due := refresh || s.read.FetchedAt == nil || now.Sub(*s.read.FetchedAt) >= FreshFor ||
		(s.read.Error != "" && now.Sub(*s.read.FetchedAt) >= retryAfter)
	known := len(knownScopes(s.prog, s.rows)) > 0 || len(s.rows) > 0
	if due && (refresh || ask || known) {
		if err := k.refresh(ctx, s); err != nil {
			return v, err
		}
	}
	if ask && s.read.Error == "" {
		if plan := k.plan(s, now, force); len(plan) > 0 && !s.fresh { // act on what the platform says now
			if err := k.refresh(ctx, s); err != nil {
				return v, err
			}
		}
		if v.Actions, err = k.act(ctx, s, force); err != nil {
			return v, err
		}
	}
	return k.view(v, s)
}

// step is one thing to do about an entry.
type step struct {
	i      int    // the entry's row
	action string // "claim", "answer", "request", or ActionNeedsManual (recorded, nothing sent)
	note   string
}

// plan is what the rules would do about s's entries now; force tries a
// claim HuntDeck stopped trying, or is waiting to try again.
func (k *Keeper) plan(s *state, now time.Time, force bool) []step {
	var out []step
	for i, r := range s.rows {
		recent := func(action string, within time.Duration) bool {
			return r.Action == action && r.ActionAt != nil && now.Sub(*r.ActionAt) < within
		}
		hasSet := r.Held && !r.Revoked
		left := r.Available != nil && *r.Available > 0
		switch {
		case !r.Offered:
		case (left && !hasSet) || (r.TopUp && r.Held && !r.Asked):
			switch {
			case force:
				out = append(out, step{i: i, action: "claim"})
			case r.GaveUpAt != nil:
			case r.TriesSince != nil && now.Sub(*r.TriesSince) >= giveUpAfter:
				out = append(out, step{i: i, action: ActionGaveUp})
			case !recent(ActionNoneLeft, claimBackoff) && !recent(ActionFailed, claimBackoff):
				out = append(out, step{i: i, action: "claim"})
			}
		case hasSet:
		case r.InquiryID != "" && !r.Asked && r.AskedWith == "" && s.asker != nil:
			if ok, why := answerable(r.Inquiry); !ok {
				if r.Action != ActionNeedsManual || r.ActionNote != why {
					out = append(out, step{i: i, action: ActionNeedsManual, note: why})
				}
			} else if force || !recent(ActionFailed, claimBackoff) {
				out = append(out, step{i: i, action: "answer"})
			}
		case r.Requestable && !r.Asked && !left && s.asker != nil:
			if !recent(ActionRequested, requestAgain) && (force || !recent(ActionFailed, claimBackoff)) {
				out = append(out, step{i: i, action: "request"})
			}
		}
	}
	return out
}

// act carries out the plan for s, records each outcome on its entry and,
// if anything was sent, reads the program again to see what came of it.
func (k *Keeper) act(ctx context.Context, s *state, force bool) ([]Action, error) {
	now := k.now().UTC().Truncate(time.Millisecond)
	plan := k.plan(s, now, force)
	if len(plan) == 0 {
		return nil, nil
	}
	var done []Action
	sent := false
	for _, st := range plan {
		r := &s.rows[st.i]
		a := Action{Scope: r.Scope, ScopeID: r.ScopeID}
		actx, cancel := context.WithTimeout(ctx, readTimeout)
		switch st.action {
		case "claim":
			sent = true
			got, err := s.fetcher.ClaimTestCredential(actx, s.prog.Handle, r.ScopeID)
			switch {
			case errors.Is(err, platform.ErrNoneLeft):
				a.Action, a.Note = ActionNoneLeft, "the pool had none left"
			case err != nil:
				a.Action, a.Note = ActionFailed, err.Error()
			case got.Held && len(got.Values) == 0:
				a.Action, a.Note = ActionClaimed, "claimed, but the platform shows no values: the program may send them by email"
			default:
				a.Action = ActionClaimed
			}
			countTry(r, a.Action == ActionClaimed, now)
		case "answer":
			aliases := s.asker.TestCredentialAliases(s.prog.Handle, now)
			if len(aliases) < 2 {
				a.Action, a.Note = ActionNeedsManual, "no platform aliases to answer with"
				break
			}
			sent = true
			if err := s.asker.AskTestCredentials(actx, s.prog.Handle, r.ScopeID, inquiryAnswer(aliases)); err != nil {
				a.Action, a.Note = ActionFailed, err.Error()
			} else {
				a.Action, a.Note = ActionAnswered, "answered with "+strings.Join(aliases, ", ")
				r.AskedWith, r.AskedAt = strings.Join(aliases, ", "), &now
			}
		case "request":
			sent = true
			if err := s.asker.AskTestCredentials(actx, s.prog.Handle, r.ScopeID, ""); err != nil {
				a.Action, a.Note = ActionFailed, err.Error()
			} else {
				a.Action, r.AskedAt = ActionRequested, &now
			}
		case ActionNeedsManual:
			a.Action, a.Note = ActionNeedsManual, st.note
		case ActionGaveUp:
			a.Action = ActionGaveUp
			a.Note = fmt.Sprintf("no set after %d daily tries over a week: HuntDeck stopped asking (it asks again when the platform shows more, or on Check now)", r.Tries)
			r.GaveUpAt = &now
		}
		cancel()
		r.Action, r.ActionNote, r.ActionAt = a.Action, a.Note, &now
		done = append(done, a)
		note := a.Note
		if a.Action == ActionAnswered {
			note = "" // the aliases sent stay out of the log
		}
		k.log.Info("test credentials: "+a.Action, "platform", s.prog.Platform, "program", s.prog.Handle, "scope", r.Scope, "note", note)
	}
	if err := k.store.SaveTestCredentials(context.WithoutCancel(ctx), s.prog.ID, s.rows, now); err != nil {
		return done, err
	}
	if sent {
		if err := k.refresh(ctx, s); err != nil {
			return done, err
		}
	}
	return done, nil
}

// Claim takes one set of test credentials from the program's pool, for
// the scope entry named scope (its identifier or platform ID), or the
// first that has sets left and isn't held. It reads the program first:
// if the user already holds a set for the entry, that's returned and
// nothing is claimed; if they hold one for another entry of the program,
// ErrAlreadyHeld, unless another.
func (k *Keeper) Claim(ctx context.Context, platformName, handle, scope string, another bool) (View, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.fetcher(platformName); !ok {
		return View{}, ErrUnsupported
	}
	v, err := k.get(ctx, platformName, handle, true, false, false)
	if err != nil {
		return v, err
	}
	if v.Error != "" {
		return v, fmt.Errorf("read test credentials before claiming: %s", v.Error)
	}
	var target *Credential
	held := false
	for i := range v.Credentials {
		c := &v.Credentials[i]
		if c.Held && !c.Revoked {
			held = true
		}
		if scope != "" && (strings.EqualFold(c.Scope, scope) || c.ScopeID == scope) {
			target = c
		}
	}
	if scope == "" {
		for i := range v.Credentials {
			if c := &v.Credentials[i]; c.Offered && (!c.Held || c.Revoked) && (c.Available == nil || *c.Available > 0) {
				target = c
				break
			}
		}
		if target == nil && held {
			return v, ErrAlreadyHeld
		}
	}
	switch {
	case target == nil && scope != "":
		return v, ErrNoScope
	case target == nil || !target.Offered:
		return v, platform.ErrNotOffered
	case target.Held && !target.Revoked && !target.TopUp:
		return v, nil // already held: nothing claimed
	case held && !another && (!target.Held || !target.TopUp):
		return v, ErrAlreadyHeld
	}
	s, err := k.load(ctx, platformName, handle)
	if err != nil {
		return v, err
	}
	cctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	got, err := s.fetcher.ClaimTestCredential(cctx, s.prog.Handle, target.ScopeID)
	now := k.now().UTC().Truncate(time.Millisecond)
	if err != nil {
		k.log.Warn("test credentials not claimed", "platform", platformName, "program", handle, "scope", target.Scope, "err", err)
		for i := range s.rows {
			if s.rows[i].ScopeID == target.ScopeID {
				s.rows[i].Action, s.rows[i].ActionAt, s.rows[i].ActionNote = ActionFailed, &now, err.Error()
				if errors.Is(err, platform.ErrNoneLeft) {
					s.rows[i].Action, s.rows[i].ActionNote = ActionNoneLeft, "the pool had none left"
				}
				countTry(&s.rows[i], false, now)
			}
		}
		_ = k.store.SaveTestCredentials(context.WithoutCancel(ctx), s.prog.ID, s.rows, now)
		return v, err
	}
	k.log.Info("test credentials claimed", "platform", platformName, "program", handle, "scope", target.Scope)
	got.Offered = true
	if s.rows, err = k.save(ctx, s.prog, s.rows, []platform.TestCredential{got}, now, true); err != nil {
		return v, err
	}
	for i := range s.rows {
		if s.rows[i].ScopeID == target.ScopeID {
			s.rows[i].Action, s.rows[i].ActionAt, s.rows[i].ActionNote = ActionClaimed, &now, ""
			countTry(&s.rows[i], true, now)
		}
	}
	if err := k.store.SaveTestCredentials(context.WithoutCancel(ctx), s.prog.ID, s.rows, now); err != nil {
		return v, err
	}
	s.read.FetchedAt, s.read.Error = &now, ""
	out, err := k.view(View{Platform: s.prog.Platform, Handle: s.prog.Handle, Supported: true}, s)
	out.Claimed = true
	out.Actions = []Action{{Scope: target.Scope, ScopeID: target.ScopeID, Action: ActionClaimed}}
	return out, err
}

// PassResult counts what a daily pass did.
type PassResult struct {
	Programs, Read, Failed int
	// Quiet counts the programs not read because nothing has happened to
	// their test credentials for a week and they were read in the last
	// one.
	Quiet   int
	Actions map[string]int // by Action constant
}

// passTargets are the platforms the daily pass covers, and which of their
// programs it reads besides those known to hand credentials out (see
// store.TestCredentialCandidates): HackerOne's bounty programs (whose
// inquiries show only to a signed-in hacker), and the Bugcrowd programs
// the user is in (private).
var passTargets = []passTarget{
	{"hackerone", "bounty"},
	{"bugcrowd", "private"},
	{"yeswehack", "bounty"},
}

type passTarget struct{ platform, which string }

// AutoAll is the daily pass: it reads each candidate program not read in
// the last passEvery (a quiet one, where nothing has happened for
// quietFor, only weekly), and asks for credentials by the package's rules.
func (k *Keeper) AutoAll(ctx context.Context) PassResult { return k.autoAll(ctx, passTargets) }

func (k *Keeper) autoAll(ctx context.Context, targets []passTarget) PassResult {
	res := PassResult{Actions: map[string]int{}}
	for _, t := range targets {
		if _, ok := k.fetcher(t.platform); !ok {
			continue
		}
		progs, err := k.store.TestCredentialCandidates(ctx, t.platform, t.which)
		if err != nil {
			k.log.Warn("test credentials: daily pass: no candidates", "platform", t.platform, "err", err)
			continue
		}
		for _, p := range progs {
			if ctx.Err() != nil {
				return res
			}
			if _, ok := k.fetcher(t.platform); !ok { // turned off meanwhile
				break
			}
			res.Programs++
			if now := k.now(); p.FetchedAt != nil {
				since := now.Sub(*p.FetchedAt)
				if since < passEvery {
					continue
				}
				if quiet := p.ActiveAt == nil || now.Sub(*p.ActiveAt) >= quietFor; quiet && since < quietEvery {
					res.Quiet++
					continue
				}
			}
			v, err := k.Get(ctx, t.platform, p.Handle, true, true)
			if err != nil || v.Error != "" {
				res.Failed++
				continue
			}
			res.Read++
			for _, a := range v.Actions {
				res.Actions[a.Action]++
			}
		}
	}
	return res
}

func (k *Keeper) fetcher(platformName string) (platform.TestCredentialFetcher, bool) {
	if k.opts.Platforms == nil || (k.opts.Enabled != nil && !k.opts.Enabled(platformName)) {
		return nil, false
	}
	p := k.opts.Platforms(platformName)
	if p == nil {
		return nil, false
	}
	f, ok := p.(platform.TestCredentialFetcher)
	return f, ok
}

// knownScopes are the scope entries to read besides those the platform
// lists: those the program's stats say hand out credentials, and those
// stored before.
func knownScopes(prog *store.ProgramDetail, rows []store.TestCredentialRow) []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if id != "" && id != platform.ProgramWide && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if prog.PublicStats != nil {
		for _, id := range prog.PublicStats.Profile.CredentialScopes {
			add(id)
		}
	}
	for _, r := range rows {
		add(r.ScopeID)
	}
	return out
}

// Inquiries: answered only when they ask who the hacker is, and nothing a
// hacker must decide or provide themselves.
var (
	identityTerms = []string{"email", "e-mail", "username", "user name", "handle", "alias"}
	manualTerms   = []string{"phone", "sms", "device", "location", "region", "country", "kyc", "document", "company",
		"business", "proof", "subscription", "payment", "identity verification", "government", "license", "upgrade",
		"already generated", "create test account", "create a test account", "create an account", "sign up", "signup"}
)

// answerable says whether an inquiry can be answered with the hacker's
// aliases alone, and if not, why.
func answerable(inquiry string) (bool, string) {
	q := strings.ToLower(inquiry)
	if strings.TrimSpace(q) == "" {
		return false, "the program asks a question HuntDeck can't read"
	}
	var blocked []string
	for _, t := range manualTerms {
		if strings.Contains(q, t) {
			blocked = append(blocked, t)
		}
	}
	if len(blocked) > 0 {
		return false, "the program asks for more than your aliases (" + strings.Join(blocked, ", ") + "): answer it on the platform"
	}
	for _, t := range identityTerms {
		if strings.Contains(q, t) {
			return true, ""
		}
	}
	return false, "the program's question isn't about who you are: answer it on the platform"
}

// inquiryAnswer is the reply to an inquiry: two accounts, one per alias.
func inquiryAnswer(aliases []string) string {
	user, _, _ := strings.Cut(aliases[0], "+")
	return "Could I have two accounts if possible?\n" +
		"Username: " + user + "\n" +
		"Account A email address: " + aliases[0] + "\n" +
		"Account B email address: " + aliases[1]
}

// save stores a read: each entry read, with when its values changed and
// when a set stopped being held; entries stored but not in got are marked
// gone, unless partial (a claim, which reads one entry): then they're left
// as stored. What HuntDeck did about an entry (its action, and what it
// sent) is kept.
func (k *Keeper) save(ctx context.Context, prog *store.ProgramDetail, rows []store.TestCredentialRow, got []platform.TestCredential, now time.Time, partial bool) ([]store.TestCredentialRow, error) {
	programID := prog.ID
	old := map[string]store.TestCredentialRow{}
	for _, r := range rows {
		old[r.ScopeID] = r
	}
	fresh := map[string]bool{}
	var out []store.TestCredentialRow
	for _, tc := range got {
		fresh[tc.ScopeID] = true
		prev, had := old[tc.ScopeID]
		r := store.TestCredentialRow{ScopeID: tc.ScopeID, Scope: tc.Scope, Offered: tc.Offered, Held: tc.Held, Revoked: tc.Revoked,
			Inquiry: tc.Inquiry, Instructions: tc.Instructions, FirstSeenAt: prev.FirstSeenAt, FetchedAt: now, ChangedAt: prev.ChangedAt,
			Available: tc.Available, TopUp: tc.TopUp, InquiryID: tc.InquiryID, Requestable: tc.Requestable, Asked: tc.Asked,
			AskedAt: tc.AskedAt, AskedWith: prev.AskedWith, Action: prev.Action, ActionAt: prev.ActionAt, ActionNote: prev.ActionNote,
			Tries: prev.Tries, TriesSince: prev.TriesSince, GaveUpAt: prev.GaveUpAt}
		if had && (prev.Tries > 0 || prev.GaveUpAt != nil) && showsMore(prev, tc) {
			r.Tries, r.TriesSince, r.GaveUpAt = 0, nil, nil
		}
		if r.AskedAt == nil {
			r.AskedAt = prev.AskedAt
		}
		if !had {
			r.FirstSeenAt = now
		}
		if tc.Held {
			r.CredentialID, r.ClaimedAt = tc.ID, tc.ClaimedAt
			s, err := k.seal(programID, tc.ScopeID, sealed{Values: tc.Values, Details: tc.Details})
			if err != nil {
				return rows, err
			}
			r.Sealed = s
			if prevVals, ok := k.openRow(programID, prev); had && prev.Held && ok && !sameSet(prevVals, sealed{Values: tc.Values, Details: tc.Details}, prev.CredentialID, tc.ID) {
				r.ChangedAt = &now
				k.log.Info("test credentials changed on the platform", "program_id", programID, "scope", tc.Scope)
			}
			if tc.Revoked {
				r.GoneAt = firstTime(prev.GoneAt, now)
			}
		} else if had && prev.Held {
			r.GoneAt = firstTime(prev.GoneAt, now)
			k.log.Info("test credentials no longer held", "program_id", programID, "scope", tc.Scope)
		} else {
			r.GoneAt = prev.GoneAt
		}
		out = append(out, r)
	}
	for _, prev := range rows {
		if fresh[prev.ScopeID] {
			continue
		}
		if partial {
			out = append(out, prev)
			continue
		}
		r := prev
		r.Offered, r.FetchedAt, r.Available, r.Requestable, r.TopUp = false, now, nil, false, false
		if prev.Held {
			r.Held, r.Sealed, r.GoneAt = false, "", firstTime(prev.GoneAt, now)
			k.log.Info("test credentials no longer held", "program_id", programID, "scope", prev.Scope)
		}
		out = append(out, r)
	}
	if err := k.store.SaveTestCredentials(context.WithoutCancel(ctx), programID, out, now); err != nil {
		return rows, err
	}
	if k.onReady != nil {
		k.notifyReady(ctx, prog, old, out)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out, nil
}

func (k *Keeper) notifyReady(ctx context.Context, prog *store.ProgramDetail, old map[string]store.TestCredentialRow, out []store.TestCredentialRow) {
	if prog == nil || k.onReady == nil {
		return
	}
	for _, r := range out {
		if !r.Held || r.Revoked || r.Sealed == "" {
			continue
		}
		prev, had := old[r.ScopeID]
		newlyHeld := !had || !prev.Held
		rotated := r.ChangedAt != nil && (prev.ChangedAt == nil || !prev.ChangedAt.Equal(*r.ChangedAt))
		if !newlyHeld && !rotated {
			continue
		}
		c, ok := k.rowToCredential(prog.ID, prog.Platform, r)
		if !ok || len(c.Values) == 0 {
			continue
		}
		k.invokeOnReady(ctx, prog, c)
	}
}

func (k *Keeper) invokeOnReady(ctx context.Context, prog *store.ProgramDetail, cred Credential) {
	cbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	defer func() {
		if recover() != nil {
			k.log.Warn("test credentials: ready callback panicked",
				"platform", prog.Platform, "program", prog.Handle, "scope", cred.Scope)
		}
	}()
	k.onReady(cbCtx, prog.Platform, prog.Handle, prog.Name, prog.URL, cred)
}

// countTry records a claim: one that got a set ends the run of tries (and
// any giving up); one that didn't counts, from the first.
func countTry(r *store.TestCredentialRow, got bool, now time.Time) {
	if got {
		r.Tries, r.TriesSince, r.GaveUpAt = 0, nil, nil
		return
	}
	r.Tries++
	if r.TriesSince == nil {
		r.TriesSince = &now
	}
}

// showsMore says the platform shows something new for an entry: more sets
// left, a top-up offered, or a set held (or another one): reason to try
// claiming again after giving up.
func showsMore(prev store.TestCredentialRow, tc platform.TestCredential) bool {
	more := tc.Available != nil && *tc.Available > 0 && (prev.Available == nil || *tc.Available > *prev.Available)
	return more || (tc.TopUp && !prev.TopUp) || (tc.Held && (!prev.Held || tc.ID != prev.CredentialID))
}

func firstTime(t *time.Time, now time.Time) *time.Time {
	if t != nil {
		return t
	}
	return &now
}

func sameSet(a, b sealed, idA, idB string) bool {
	return idA == idB && a.Details == b.Details && maps.Equal(a.Values, b.Values)
}

// view is v with s's rows opened.
func (k *Keeper) view(v View, s *state) (View, error) {
	v.FetchedAt, v.Error = s.read.FetchedAt, s.read.Error
	v.Credentials = []Credential{}
	for _, r := range s.rows {
		c, ok := k.rowToCredential(s.prog.ID, s.prog.Platform, r)
		if !ok {
			return v, ErrSealed
		}
		v.Credentials = append(v.Credentials, c)
	}
	return v, nil
}

func (k *Keeper) rowToCredential(programID int64, platformName string, r store.TestCredentialRow) (Credential, bool) {
	c := Credential{Scope: r.Scope, ScopeID: r.ScopeID, Offered: r.Offered, Held: r.Held, Revoked: r.Revoked, CredentialID: r.CredentialID,
		Inquiry: r.Inquiry, Instructions: r.Instructions, ClaimedAt: r.ClaimedAt, FirstSeenAt: r.FirstSeenAt, FetchedAt: r.FetchedAt,
		ChangedAt: r.ChangedAt, GoneAt: r.GoneAt, Available: r.Available, TopUp: r.TopUp, Requestable: r.Requestable,
		Asked: r.Asked, AskedAt: r.AskedAt, AskedWith: r.AskedWith, Action: r.Action, ActionAt: r.ActionAt, ActionNote: r.ActionNote,
		Tries: r.Tries, GaveUpAt: r.GaveUpAt}
	if r.Held && r.Sealed != "" {
		sv, ok := k.openRow(programID, r)
		if !ok {
			return c, false
		}
		c.Values, c.Details = sv.Values, sv.Details
		c.Username, c.Password = pick(sv.Values, userKey), pick(sv.Values, passKey)
		c.Accounts = ParseAccounts(platformName, sv.Values)
	}
	c.Status = status(c)
	return c, true
}

// status sums up where an entry stands.
func status(c Credential) string {
	left := c.Available != nil && *c.Available > 0
	switch {
	case c.Held && c.Revoked:
		return StatusRevoked
	case c.Held && len(c.Values) == 0:
		return StatusHeldNoValues
	case c.Held:
		return StatusHeld
	case !c.Offered:
		return StatusNotOffered
	case left && c.GaveUpAt != nil:
		return StatusGaveUp
	case left:
		return StatusAvailable
	case c.Asked || c.Action == ActionAnswered || c.Action == ActionRequested:
		return StatusPending
	case c.Action == ActionNeedsManual:
		return StatusNeedsManual
	case c.Inquiry != "":
		return StatusInquiry
	case c.Requestable:
		return StatusRequestable
	}
	return StatusNoneLeft
}

var (
	userKey = regexp.MustCompile(`(?i)^(user(_?name)?|login|e-?mail|account)[_ -]?\d*$`)
	passKey = regexp.MustCompile(`(?i)^(pass(word)?|pwd|secret)[_ -]?\d*$`)
)

// pick is the value of the first key (in order) that re matches.
func pick(values map[string]string, re *regexp.Regexp) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		if re.MatchString(k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		return ""
	}
	return values[keys[0]]
}

// sealName binds a sealed set to its program and scope entry, so it opens
// only there.
func sealName(programID int64, scopeID string) string {
	return fmt.Sprintf("test-credentials/%d/%s", programID, scopeID)
}

func (k *Keeper) seal(programID int64, scopeID string, s sealed) (string, error) {
	if k.box == nil {
		box, err := secretbox.LoadOrCreate(k.opts.KeyPath)
		if err != nil {
			return "", fmt.Errorf("test credentials: encryption key: %w", err)
		}
		k.box = box
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return k.box.Seal(sealName(programID, scopeID), string(b))
}

// openRow opens a stored set; ok is false if it can't be.
func (k *Keeper) openRow(programID int64, r store.TestCredentialRow) (sealed, bool) {
	var s sealed
	if r.Sealed == "" {
		return s, false
	}
	if k.box == nil {
		box, err := secretbox.Load(k.opts.KeyPath)
		if err != nil {
			return s, false
		}
		k.box = box
	}
	plain, err := k.box.Open(sealName(programID, r.ScopeID), r.Sealed)
	if err != nil || json.Unmarshal([]byte(plain), &s) != nil {
		return sealed{}, false
	}
	return s, true
}
