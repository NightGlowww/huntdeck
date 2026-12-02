package hackerone

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// fakeCreds answers the website's test-credential queries: programs'
// scope entries handing out credentials from a pool or through an
// inquiry, the set the signed-in hacker holds for each, claims and
// inquiry answers.
type fakeCreds struct {
	mu      sync.Mutex
	scopes  map[string]*fakeCredScope // by scope ID
	claims  int                       // claimAssetCredential mutations
	answers []string                  // inquiry answers' details
}

type fakeCredScope struct {
	team, identifier string
	pool             bool           // hands out from a pool
	inquiry          string         // the inquiry's question, if it has one
	answered         bool           // the hacker answered it
	held             map[string]any // the hacker's set; nil if none
	revoked          bool
	left             int // sets left to claim
}

func (f *fakeCreds) node(id string, signedIn bool) map[string]any {
	s := f.scopes[id]
	var claimed, inquiry any
	if s.held != nil && signedIn {
		claimed = map[string]any{"_id": "c" + id, "claimed_at": "2026-09-14T06:00:57.714Z", "revoked": s.revoked,
			"credentials": s.held, "account_details": "Sign in at the tenant URL."}
	}
	if s.inquiry != "" {
		var responses []any
		if s.answered {
			responses = append(responses, map[string]any{"created_at": "2026-12-01T09:00:00Z", "user": map[string]any{"username": "user"}})
		}
		inquiry = map[string]any{"id": "inq-" + id, "description": s.inquiry,
			"credential_inquiry_responses": map[string]any{"nodes": responses}}
	}
	return map[string]any{"_id": id, "asset_identifier": s.identifier, "credentials_available_count": s.left,
		"claimed_credential": claimed, "credential_inquiry": inquiry}
}

func scopeIDOf(t *testing.T, gid any) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(fmt.Sprint(gid))
	if err != nil {
		t.Fatalf("scope ID %v isn't a global ID", gid)
	}
	id, ok := strings.CutPrefix(string(b), "gid://hackerone/StructuredScope/")
	if !ok {
		t.Fatalf("scope ID %q isn't a structured scope's", b)
	}
	return id
}

func (f *fakeCreds) answer(t *testing.T) func(string, map[string]any, bool) (any, bool) {
	return func(query string, vars map[string]any, signedIn bool) (any, bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case strings.HasPrefix(query, "query TestCredentials"):
			h, _ := vars["h"].(string)
			ids := map[string]bool{}
			if list, ok := vars["ids"].([]any); ok {
				for _, v := range list {
					ids[fmt.Sprint(v)] = true
				}
			}
			pool, inquiry, known := []any{}, []any{}, []any{}
			found := false
			for id, s := range f.scopes {
				if s.team != h {
					continue
				}
				found = true
				switch {
				case s.pool:
					pool = append(pool, f.node(id, signedIn))
				case s.inquiry != "":
					inquiry = append(inquiry, f.node(id, signedIn))
				}
				if ids[id] {
					known = append(known, f.node(id, signedIn))
				}
			}
			var team any
			if found {
				team = map[string]any{"credential_instruction": "Accounts reset nightly.",
					"pool": map[string]any{"nodes": pool}, "inquiry": map[string]any{"nodes": inquiry}, "known": map[string]any{"nodes": known}}
			}
			return map[string]any{"data": map[string]any{"me": map[string]any{"username": "user"}, "team": team}}, true
		case strings.HasPrefix(query, "mutation ClaimTestCredential"):
			f.claims++
			in, _ := vars["input"].(map[string]any)
			s := f.scopes[scopeIDOf(t, in["structured_scope_id"])]
			if s == nil || s.left == 0 {
				return map[string]any{"data": map[string]any{"claimAssetCredential": map[string]any{"was_successful": false,
					"errors": map[string]any{"edges": []any{map[string]any{"node": map[string]any{"type": "ARGUMENT_ERROR",
						"message": "There are no credentials available"}}}}}}}, true
			}
			s.left--
			s.held, s.revoked = map[string]any{"username": "claimed@example.com", "password": "claimed-pw"}, false
			return map[string]any{"data": map[string]any{"claimAssetCredential": map[string]any{"was_successful": true}}}, true
		case strings.HasPrefix(query, "mutation AnswerCredentialInquiry"):
			in, _ := vars["input"].(map[string]any)
			id, _ := in["credential_inquiry_id"].(string)
			for sid, s := range f.scopes {
				if "inq-"+sid == id {
					s.answered = true
					f.answers = append(f.answers, fmt.Sprint(in["details"]))
				}
			}
			return map[string]any{"data": map[string]any{"createCredentialInquiryResponse": map[string]any{"was_successful": true}}}, true
		}
		return nil, false
	}
}

func credsClient(t *testing.T) (*Client, *fakeCreds) {
	t.Helper()
	site := newFakeSite(t)
	f := &fakeCreds{scopes: map[string]*fakeCredScope{
		"101": {team: "acme", identifier: "https://app.example.com", pool: true,
			held: map[string]any{"username": "hunter1@example.com", "password": "pw-1", "tenant": "t-42", "seats": 2}},
		"102": {team: "acme", identifier: "https://admin.example.com", pool: true, left: 1},
		"103": {team: "globex", identifier: "https://globex.example.net", pool: true, left: 5},
		"104": {team: "acme", identifier: "https://old.example.com", held: map[string]any{"username": "old@example.com"}, revoked: true},
		"105": {team: "acme", identifier: "https://empty.example.com", pool: true},
		"106": {team: "acme", identifier: "https://ask.example.com", inquiry: "Which @wearehackerone.com email should we invite?"},
	}}
	site.extra = f.answer(t)
	logins := 0
	return webClient(t, nil, site, &logins, nil), f
}

func TestTestCredentials(t *testing.T) {
	t.Parallel()
	c, _ := credsClient(t)
	// 103 is another program's entry, 999 is gone: neither is read.
	got, err := c.TestCredentials(context.Background(), "acme", []string{"104", "103", "999", "not-an-id"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, tc := range got {
		lines = append(lines, fmt.Sprintf("%s %s offered=%v left=%d held=%v revoked=%v inquiry=%v values=%v",
			tc.ScopeID, tc.Scope, tc.Offered, *tc.Available, tc.Held, tc.Revoked, tc.InquiryID != "", tc.Values))
	}
	want := []string{
		"102 https://admin.example.com offered=true left=1 held=false revoked=false inquiry=false values=map[]",
		"101 https://app.example.com offered=true left=0 held=true revoked=false inquiry=false values=map[password:pw-1 seats:2 tenant:t-42 username:hunter1@example.com]",
		"106 https://ask.example.com offered=true left=0 held=false revoked=false inquiry=true values=map[]",
		"105 https://empty.example.com offered=true left=0 held=false revoked=false inquiry=false values=map[]",
		"104 https://old.example.com offered=false left=0 held=true revoked=true inquiry=false values=map[username:old@example.com]",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	for _, tc := range got {
		if tc.Instructions != "Accounts reset nightly." {
			t.Errorf("%s: instructions %q", tc.ScopeID, tc.Instructions)
		}
		if tc.Held && (tc.Details == "" || tc.ClaimedAt == nil || tc.ID == "") {
			t.Errorf("%s: held set without its details: %+v", tc.ScopeID, tc)
		}
	}
	if _, err := c.TestCredentials(context.Background(), "nope", nil); !errors.Is(err, platform.ErrProgramNotFound) {
		t.Errorf("unknown program: %v", err)
	}
}

func TestClaimTestCredential(t *testing.T) {
	t.Parallel()
	c, f := credsClient(t)
	ctx := context.Background()
	got, err := c.ClaimTestCredential(ctx, "acme", "102")
	if err != nil || !got.Held || got.Values["username"] != "claimed@example.com" || f.claims != 1 {
		t.Fatalf("claim: %+v, %v (%d claims)", got, err, f.claims)
	}
	// Held already: returned, not claimed again.
	if got, err := c.ClaimTestCredential(ctx, "acme", "102"); err != nil || !got.Held || f.claims != 1 {
		t.Errorf("second claim: %+v, %v (%d claims)", got, err, f.claims)
	}
	_, err = c.ClaimTestCredential(ctx, "acme", "105")
	if !errors.Is(err, platform.ErrNoneLeft) || f.claims != 2 {
		t.Errorf("empty pool: %v", err)
	}
	if strings.Contains(fmt.Sprint(err), "pw") {
		t.Errorf("an error carries a value: %v", err)
	}
	// Another program's entry, and one that hands none out, aren't claimed.
	for _, id := range []string{"103", "104"} {
		if _, err := c.ClaimTestCredential(ctx, "acme", id); !errors.Is(err, platform.ErrNotOffered) {
			t.Errorf("claim %s: %v, want ErrNotOffered", id, err)
		}
	}
	if f.claims != 2 {
		t.Errorf("%d claims sent, want 2", f.claims)
	}
}

func TestAnswerCredentialInquiry(t *testing.T) {
	t.Parallel()
	c, f := credsClient(t)
	ctx := context.Background()
	aliases := c.TestCredentialAliases("Acme Corp", time.Unix(1764579600, 0))
	if fmt.Sprint(aliases) != "[user+acme-corp-cred-a-1764579600@wearehackerone.com user+acme-corp-cred-b-1764579600@wearehackerone.com]" {
		t.Errorf("aliases %v", aliases)
	}
	if err := c.AskTestCredentials(ctx, "acme", "106", "two accounts please"); err != nil || len(f.answers) != 1 {
		t.Fatalf("answer: %v (%v)", err, f.answers)
	}
	// Answered: read so, and never answered twice.
	got, _ := c.TestCredentials(ctx, "acme", nil)
	for _, tc := range got {
		if tc.ScopeID == "106" && (!tc.Asked || tc.AskedAt == nil) {
			t.Errorf("answered inquiry: %+v", tc)
		}
	}
	if err := c.AskTestCredentials(ctx, "acme", "106", "again"); err != nil || len(f.answers) != 1 {
		t.Errorf("second answer: %v (%v)", err, f.answers)
	}
	if err := c.AskTestCredentials(ctx, "acme", "102", "x"); !errors.Is(err, platform.ErrNotOffered) {
		t.Errorf("answer without an inquiry: %v", err)
	}
}

func TestTestCredentialsNeedTheLogin(t *testing.T) {
	t.Parallel()
	c, err := New(Options{Username: "user", Token: "token"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.TestCredentials(context.Background(), "acme", nil); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Errorf("without the website login: %v", err)
	}
}
