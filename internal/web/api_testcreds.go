package web

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/testcreds"
)

// Test credentials: the accounts a program hands out for some scope
// entries, and the set the user holds for each. Their values are secrets:
// only these endpoints show them (never the program's other pages, its
// API, CSV or exports), every answer is no-store, and a read-only copy
// doesn't serve them.

// TestCredentialKeeper reads and claims test credentials; see
// testcreds.Keeper.
type TestCredentialKeeper interface {
	Get(ctx context.Context, platform, handle string, refresh, ask bool) (testcreds.View, error)
	Stored(ctx context.Context, platform, handle string) (testcreds.View, error)
	Check(ctx context.Context, platform, handle string) (testcreds.View, error)
	Supports(platform string) bool
	Claim(ctx context.Context, platform, handle, scope string, another bool) (testcreds.View, error)
}

// apiTestCredentials answers a program's test credentials: the stored
// read, or a fresh one when it's stale or ?refresh=1, after asking for
// them on the platform by testcreds' rules unless ?ask=0.
func (s *server) apiTestCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.TestCredentials == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	q := r.URL.Query()
	ask := q.Get("ask") == "" || isTrue(q.Get("ask"))
	v, err := s.TestCredentials.Get(r.Context(), r.PathValue("platform"), r.PathValue("handle"), isTrue(q.Get("refresh")), ask)
	if err != nil {
		s.testCredentialsError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, testCredentialsJSON(v))
}

// apiClaimTestCredentials claims one set from the program's pool (scope=
// the entry; another=1 when the user already holds a set for another of
// its entries).
func (s *server) apiClaimTestCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.TestCredentials == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	q := r.URL.Query()
	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = strings.TrimSpace(r.PostFormValue("scope"))
	}
	another := isTrue(q.Get("another")) || isTrue(r.PostFormValue("another"))
	v, err := s.TestCredentials.Claim(r.Context(), r.PathValue("platform"), r.PathValue("handle"), scope, another)
	if err != nil {
		s.testCredentialsError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, testCredentialsJSON(v))
}

// testCredentialsError answers err with its status and code. Errors here
// carry no credential values (the platform packages and Keeper never put
// any in), so the platform's own reason is passed on.
func (s *server) testCredentialsError(w http.ResponseWriter, r *http.Request, err error) {
	var code, msg string
	var status int
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "program not found")
		return
	case errors.Is(err, testcreds.ErrUnsupported):
		code, status = "unsupported", http.StatusNotImplemented
	case errors.Is(err, testcreds.ErrAlreadyHeld):
		code, status = "already_held", http.StatusConflict
		msg = err.Error() + "; add another=1 to claim one more"
	case errors.Is(err, testcreds.ErrNoScope):
		code, status = "no_scope", http.StatusNotFound
	case errors.Is(err, platform.ErrNotOffered):
		code, status = "not_offered", http.StatusConflict
	case errors.Is(err, platform.ErrNoneLeft):
		code, status = "none_left", http.StatusConflict
	case errors.Is(err, platform.ErrNoWebLogin):
		code, status = "no_login", http.StatusServiceUnavailable
	case errors.Is(err, testcreds.ErrSealed):
		code, status = "sealed", http.StatusInternalServerError
	case errors.Is(err, context.Canceled):
		return
	default:
		code, status = "platform_error", http.StatusBadGateway
	}
	if msg == "" {
		msg = err.Error()
	}
	writeJSON(w, status, apiErrorJSON{Error: msg, Code: code})
}

func testCredentialsJSON(v testcreds.View) apiTestCredentialsJSON {
	out := apiTestCredentialsJSON{Platform: v.Platform, Handle: v.Handle, Supported: v.Supported, FetchedAt: v.FetchedAt,
		Error: v.Error, Claimed: v.Claimed, Credentials: []apiTestCredential{}, Actions: []apiTestCredentialAction{}}
	for _, c := range v.Credentials {
		ac := apiTestCredential{ScopeIdentifier: c.Scope, ScopeID: c.ScopeID, Status: c.Status, Offered: c.Offered,
			Held: c.Held, Revoked: c.Revoked, Username: c.Username, Password: c.Password, Fields: c.Values, Notes: c.Details,
			Available: c.Available, TopUp: c.TopUp, Requestable: c.Requestable, Asked: c.Asked, AskedAt: c.AskedAt, AskedWith: c.AskedWith,
			Inquiry: c.Inquiry, Instructions: c.Instructions, CredentialID: c.CredentialID, ClaimedAt: c.ClaimedAt,
			FirstSeenAt: c.FirstSeenAt, FetchedAt: c.FetchedAt, ChangedAt: c.ChangedAt, GoneAt: c.GoneAt, Source: v.Platform}
		if c.Action != "" {
			ac.LastAction = &apiTestCredentialLastAction{Action: c.Action, At: c.ActionAt, Note: c.ActionNote}
		}
		ac.Accounts = []apiTestCredentialAccount{}
		for _, a := range c.Accounts {
			extra := a.Extra
			if extra == nil {
				extra = map[string]string{}
			}
			ac.Accounts = append(ac.Accounts, apiTestCredentialAccount{Label: a.Label, SourceField: a.SourceField, SourceFields: a.SourceFields,
				Parsed: a.Parsed, ParseNote: a.ParseNote, Username: a.Username, Email: a.Email, Password: a.Password, URL: a.URL,
				Extra: extra, Raw: a.Raw})
		}
		out.Credentials = append(out.Credentials, ac)
	}
	for _, a := range v.Actions {
		out.Actions = append(out.Actions, apiTestCredentialAction{ScopeIdentifier: a.Scope, ScopeID: a.ScopeID, Action: a.Action, Note: a.Note})
	}
	return out
}
