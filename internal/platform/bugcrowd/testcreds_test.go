package bugcrowd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// fakeCreds is an engagement's credentials: sets handed out, one left in
// the pool, and the brief's buttons.
type fakeCreds struct {
	mu        sync.Mutex
	held      []map[string]any
	available bool
	topUp     bool
	pending   bool
	refuse    string // a claim is refused (422) with this reason
	claims    int
	requests  int
}

func (f *fakeCreds) serve(t *testing.T) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		posted := func() bool {
			if r.Method != http.MethodPost || r.Header.Get("X-CSRF-TOKEN") != "brief-token" {
				t.Errorf("%s %s without the brief's token", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusUnprocessableEntity)
				return false
			}
			return true
		}
		switch r.URL.Path {
		case "/engagements/acme":
			_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="brief-token"></head></html>`))
		case "/engagements/acme/credentials.json":
			var pending any
			if f.pending {
				pending = map[string]any{"createdAtStr": "1 Dec 2026"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"displayCredentials": true, "credentialsSetAvailable": f.available,
				"topUppable": f.topUp, "credentialsPath": "/engagements/acme/credentials",
				"credentialRequestsPath": "/engagements/acme/credential_requests", "pendingCredentialRequest": pending, "credentials": f.held})
		case "/engagements/acme/credentials":
			if posted() && f.refuse != "" {
				f.claims++
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{f.refuse}})
			} else if r.Method == http.MethodPost {
				f.claims++
				f.held = append(f.held, map[string]any{"id": "c2", "bucketName": "Admin", "value": "admin@example.com / pw-2"})
				f.available = false
				_, _ = w.Write([]byte(`{}`))
			}
		case "/engagements/acme/credential_requests":
			if posted() {
				f.requests++
				f.pending = true
				_, _ = w.Write([]byte(`{}`))
			}
		case "/engagements/plain/credentials.json":
			w.WriteHeader(http.StatusNotFound)
		default:
			return false
		}
		return true
	}
}

func TestBugcrowdTestCredentials(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	creds := &fakeCreds{held: []map[string]any{
		{"id": "c1", "bucketName": "User", "value": "user@example.com / pw-1"},
		{"id": "c0", "bucketName": "User", "value": "user2@example.com / pw-0"},
	}}
	f.extra = creds.serve(t)
	c := f.client(t, Options{Session: goodSession})
	ctx := context.Background()

	got, err := c.TestCredentials(ctx, "acme", nil)
	if err != nil || len(got) != 1 {
		t.Fatalf("read: %+v, %v", got, err)
	}
	tc := got[0]
	if tc.ScopeID != platform.ProgramWide || !tc.Held || !tc.Offered || tc.ID != "c0,c1" ||
		tc.Values["User"] != "user@example.com / pw-1" || tc.Values["User (2)"] != "user2@example.com / pw-0" || *tc.Available != 0 || tc.Requestable {
		t.Errorf("read: %+v", tc)
	}
	if got, err := c.TestCredentials(ctx, "plain", nil); err != nil || len(got) != 0 {
		t.Errorf("a program without credentials: %+v, %v", got, err)
	}

	// Held and nothing to top up: no claim. None left: ErrNoneLeft.
	if _, err := c.ClaimTestCredential(ctx, "acme", platform.ProgramWide); err != nil || creds.claims != 0 {
		t.Errorf("claim while held: %v (%d claims)", err, creds.claims)
	}
	// More to complete the set, but Bugcrowd refuses: its reason is said.
	creds.topUp, creds.refuse = true, "No credentials left in bucket"
	if _, err := c.ClaimTestCredential(ctx, "acme", platform.ProgramWide); err == nil || creds.claims != 1 ||
		!strings.Contains(err.Error(), "HTTP 422: No credentials left in bucket") {
		t.Errorf("refused top-up: %v (%d claims)", err, creds.claims)
	}
	creds.topUp, creds.refuse, creds.claims = false, "", 0
	creds.held = nil
	if got, _ := c.TestCredentials(ctx, "acme", nil); !got[0].Requestable {
		t.Errorf("none held, none left: not requestable: %+v", got[0])
	}
	if _, err := c.ClaimTestCredential(ctx, "acme", platform.ProgramWide); !errors.Is(err, platform.ErrNoneLeft) {
		t.Errorf("claim with none left: %v", err)
	}
	// One available: claimed, with the brief's token.
	creds.available = true
	tc, err = c.ClaimTestCredential(ctx, "acme", platform.ProgramWide)
	if err != nil || creds.claims != 1 || tc.Values["Admin"] != "admin@example.com / pw-2" {
		t.Errorf("claim: %+v, %v", tc, err)
	}
	if err != nil && strings.Contains(err.Error(), "pw-") {
		t.Errorf("an error carries a value: %v", err)
	}

	// Request: once; nothing while pending.
	if err := c.AskTestCredentials(ctx, "acme", platform.ProgramWide, ""); err != nil || creds.requests != 1 {
		t.Errorf("request: %v (%d)", err, creds.requests)
	}
	if err := c.AskTestCredentials(ctx, "acme", platform.ProgramWide, ""); err != nil || creds.requests != 1 {
		t.Errorf("second request: %v (%d)", err, creds.requests)
	}
	if err := c.AskTestCredentials(ctx, "acme", "123", ""); !errors.Is(err, platform.ErrNotOffered) {
		t.Errorf("request for a target: %v", err)
	}
	if c.TestCredentialAliases("acme", testNow) != nil {
		t.Error("Bugcrowd has aliases to give")
	}
}

func TestBugcrowdTestCredentialsNeedTheLogin(t *testing.T) {
	t.Parallel()
	c := newFake(t).client(t, Options{})
	if _, err := c.TestCredentials(context.Background(), "acme", nil); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Errorf("public-only: %v", err)
	}
}
