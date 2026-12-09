package gobugfree

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/sessionjar"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func makeTestJWT(t *testing.T, typ, sub string, exp int64) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := map[string]any{"iat": 1700000000, "exp": exp}
	if typ != "" {
		claims["typ"] = typ
	}
	if sub != "" {
		claims["preferred_username"] = sub
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	pl := base64.RawURLEncoding.EncodeToString(payload)
	sig := base64.RawURLEncoding.EncodeToString([]byte("synthetic-signature"))
	return hdr + "." + pl + "." + sig
}

func newTestClient(t *testing.T, opts Options) *Client {
	t.Helper()
	if opts.Rate == 0 {
		opts.Rate = 100
	}
	c, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

func TestCredentialsAndTokenFormats(t *testing.T) {
	expUnix := int64(1893456000) // 2030-01-01T00:00:00Z
	accessJWT := makeTestJWT(t, "Bearer", "sample_user", expUnix)
	refreshJWT := makeTestJWT(t, "Refresh", "sample_user", expUnix+3600)

	tests := []struct {
		name        string
		opts        Options
		wantLen     int
		wantName    string
		wantAcct    string
		wantAccess  string
		wantRefresh string
		wantCookie  bool
	}{
		{
			name:     "public only returns nil credentials",
			opts:     Options{PublicOnly: true, Token: accessJWT, Email: "sample@example.com", Password: "secret"},
			wantLen:  0,
			wantAcct: "",
		},
		{
			name:       "bearer access token",
			opts:       Options{Token: "Bearer " + accessJWT},
			wantLen:    1,
			wantName:   "API token",
			wantAcct:   "sample_user",
			wantAccess: accessJWT,
		},
		{
			name:        "keycloak refresh token JWT",
			opts:        Options{Token: refreshJWT},
			wantLen:     1,
			wantName:    "API token",
			wantAcct:    "sample_user",
			wantRefresh: refreshJWT,
		},
		{
			name:        "refresh_token= prefix sets account handle cleanly",
			opts:        Options{Token: "refresh_token=" + refreshJWT},
			wantLen:     1,
			wantName:    "API token",
			wantAcct:    "sample_user",
			wantRefresh: refreshJWT,
		},
		{
			name:       "session cookie value",
			opts:       Options{Token: "session=synthetic-session-cookie"},
			wantLen:    1,
			wantName:   "API token",
			wantCookie: true,
		},
		{
			name:     "website login uses Website login credential name",
			opts:     Options{Email: "SampleUser@Example.COM", Password: "secret", WebHost: weblogin.NewHost(weblogin.Chrome{})},
			wantLen:  1,
			wantName: "Website login",
			wantAcct: "sampleuser@example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestClient(t, tc.opts)
			if got := c.Account(); got != tc.wantAcct {
				t.Errorf("Account() = %q, want %q", got, tc.wantAcct)
			}
			creds := c.Credentials()
			if len(creds) != tc.wantLen {
				t.Fatalf("len(Credentials()) = %d, want %d", len(creds), tc.wantLen)
			}
			if tc.wantLen == 0 {
				return
			}
			if creds[0].Name != tc.wantName {
				t.Errorf("Credential.Name = %q, want %q", creds[0].Name, tc.wantName)
			}
			gotA, gotR := c.tokens()
			if gotA != tc.wantAccess || gotR != tc.wantRefresh {
				t.Errorf("tokens = (%q, %q), want (%q, %q)", gotA, gotR, tc.wantAccess, tc.wantRefresh)
			}
			if tc.wantCookie && !c.hasSessionCookie() {
				t.Error("expected session cookie in jar")
			}
		})
	}

	if _, err := New(Options{Email: "only-email@example.com"}); err == nil {
		t.Fatal("expected error when Email is set without Password")
	}
}

func TestPublicModeProgramsAndScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected Authorization header in public mode")
		}
		switch r.URL.Path {
		case "/public/engagements":
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("expected Accept: application/json, got %q", r.Header.Get("Accept"))
			}
			_, _ = w.Write(readFixture(t, "public_engagements.json"))
		case "/public/engagements/acme/acme-bounty":
			if r.Header.Get("Accept") != "text/html" {
				t.Errorf("expected Accept: text/html, got %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(readFixture(t, "engagement_detail_acme.html"))
		case "/public/engagements/globex/globex-private":
			if r.Header.Get("Accept") != "text/html" {
				t.Errorf("expected Accept: text/html, got %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(readFixture(t, "engagement_detail_locked.html"))
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})
	listing, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if !listing.Complete || len(listing.Programs) != 2 {
		t.Fatalf("got %d programs complete=%v, want 2 complete=true", len(listing.Programs), listing.Complete)
	}
	acme := listing.Programs[0]
	if acme.Handle != "acme--acme-bounty" || acme.PlatformID != "acme/acme-bounty" {
		t.Errorf("unexpected handle/platformID: %q / %q", acme.Handle, acme.PlatformID)
	}
	if acme.URL != srv.URL+"/public/engagements/acme/acme-bounty" {
		t.Errorf("unexpected public URL: %q", acme.URL)
	}
	if !acme.OffersBounty || listing.Programs[1].OffersBounty {
		t.Errorf("unexpected OffersBounty flags: acme=%v globex=%v", acme.OffersBounty, listing.Programs[1].OffersBounty)
	}
	// Regression guard: ListPrograms must leave Policy empty so quick polls never overwrite
	// the full policy saved by FetchScopeDetail via COALESCE(NULLIF(excluded.policy, ''), policy).
	for _, p := range listing.Programs {
		if p.Policy != "" {
			t.Errorf("ListPrograms(public) set Policy=%q on %s, want empty string", p.Policy, p.Handle)
		}
	}

	entries, detail, err := c.FetchScopeDetail(context.Background(), acme)
	if err != nil {
		t.Fatalf("FetchScopeDetail: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected parsed scope entries")
	}
	if detail.Requirements == nil || !detail.Requirements.IDVerified {
		t.Errorf("unexpected Requirements: %+v", detail.Requirements)
	}
	if detail.Facts == nil || detail.Facts.SafeHarbor != "full" || detail.Facts.OffersBounty == nil || !*detail.Facts.OffersBounty {
		t.Errorf("unexpected Facts: %+v", detail.Facts)
	}
	if len(detail.Rewards) != 1 || detail.Rewards[0].Critical.Max != 3000 {
		t.Errorf("unexpected Rewards: %+v", detail.Rewards)
	}

	if _, _, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "globex--globex-private"}); !errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("expected ErrScopeUnavailable for locked public engagement, got %v", err)
	}
}

func TestAuthenticatedPaginationRefreshAndPartialFailure(t *testing.T) {
	expFuture := time.Now().Add(time.Hour).Unix()
	freshAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture)
	refreshTok := makeTestJWT(t, "Refresh", "sample_user", expFuture+3600)

	t.Run("refresh_token exchanges at IDURL and paginates 24 per page", func(t *testing.T) {
		var tokenCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/protocol/openid-connect/token":
				tokenCalls.Add(1)
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				if r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("client_id") != "agent" || r.Form.Get("refresh_token") != refreshTok {
					t.Errorf("unexpected token form: %v", r.Form)
				}
				_ = json.NewEncoder(w).Encode(tokenResponse{
					AccessToken:  freshAccess,
					RefreshToken: refreshTok,
					ExpiresIn:    300,
				})
			case "/engagements":
				if r.Header.Get("Authorization") != "Bearer "+freshAccess {
					t.Errorf("missing/wrong Authorization header: %q", r.Header.Get("Authorization"))
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				if r.URL.Query().Get("page") == "2" {
					_, _ = w.Write(readFixture(t, "engagements_p2.json"))
				} else {
					_, _ = w.Write(readFixture(t, "engagements_p1.json"))
				}
			default:
				t.Errorf("unexpected path: %s", r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, IDURL: srv.URL, Token: refreshTok})
		listing, err := c.ListPrograms(context.Background())
		if err != nil {
			t.Fatalf("ListPrograms: %v", err)
		}
		if tokenCalls.Load() != 1 {
			t.Errorf("expected 1 refresh call, got %d", tokenCalls.Load())
		}
		if !listing.Complete || len(listing.Programs) != 26 {
			t.Fatalf("got %d programs complete=%v, want 26 complete=true", len(listing.Programs), listing.Complete)
		}

		byHandle := map[string]platform.Program{}
		for _, p := range listing.Programs {
			byHandle[p.Handle] = p
		}
		priv := byHandle["globex--globex-private"]
		if !priv.Private || priv.State != platform.StatePaused || priv.Currency != "EUR" {
			t.Errorf("unexpected private program: %+v", priv)
		}
		for _, p := range listing.Programs {
			if p.Policy != "" {
				t.Errorf("ListPrograms(auth) set Policy=%q on %s, want empty string", p.Policy, p.Handle)
			}
		}
	})

	t.Run("stops cleanly on repeating first ID and sets Complete=false on partial failure", func(t *testing.T) {
		var p2Fail atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/engagements" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.URL.Query().Get("page") == "2" && p2Fail.Load() {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"status":400,"title":"Bad Request","message":"bad page"}`))
				return
			}
			// Always return page 1 (24 items) -> must stop on page 2 via repeating first ID!
			_, _ = w.Write(readFixture(t, "engagements_p1.json"))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: freshAccess})
		listing, err := c.ListPrograms(context.Background())
		if err != nil {
			t.Fatalf("ListPrograms repeating page: %v", err)
		}
		if !listing.Complete || len(listing.Programs) != 24 {
			t.Fatalf("got %d complete=%v, want 24 complete=true", len(listing.Programs), listing.Complete)
		}

		p2Fail.Store(true)
		partial, err := c.ListPrograms(context.Background())
		if err == nil {
			t.Fatal("expected error on page 2 failure")
		}
		if partial.Complete || len(partial.Programs) != 24 {
			t.Fatalf("expected Complete=false with 24 partial programs, got %d complete=%v", len(partial.Programs), partial.Complete)
		}
	})
}

func TestFetchScopePrefixCleanupLockedAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/engagements/acme/acme-bounty":
			_, _ = w.Write(readFixture(t, "engagement_detail_acme.json"))
		case "/engagements/globex/globex-private":
			_, _ = w.Write(readFixture(t, "engagement_detail_locked.json"))
		case "/engagements/missing/none":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})

	// Test resolveOrgSlug fallback via Handle ("org--slug") and PlatformID ("org/slug").
	entries, detail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "acme--acme-bounty"})
	if err != nil {
		t.Fatalf("FetchScopeDetail acme: %v", err)
	}

	byIdent := map[string]platform.ScopeEntry{}
	for _, e := range entries {
		byIdent[e.Identifier] = e
	}

	if e, ok := byIdent["app.example.com"]; !ok || !e.InScope || e.AssetType != scope.AssetDomain ||
		!strings.Contains(e.Instruction, "Website") || !strings.Contains(e.Instruction, "Main web application") {
		t.Errorf("unexpected app.example.com entry: %+v", e)
	}
	if e, ok := byIdent["id.example.com"]; !ok || !e.InScope || !strings.Contains(e.Instruction, "only misconfigurations") {
		t.Errorf("unexpected id.example.com entry: %+v", e)
	}
	if e, ok := byIdent["*.api.example.org"]; !ok || e.AssetType != scope.AssetWildcard || !e.BountyEligible {
		t.Errorf("unexpected *.api.example.org entry: %+v", e)
	}
	if _, ok := byIdent["www.example.com"]; !ok {
		t.Errorf("expected expanded www.example.com in %+v", entries)
	}
	if _, ok := byIdent["www.example.ch"]; !ok {
		t.Errorf("expected expanded www.example.ch in %+v", entries)
	}
	if e, ok := byIdent["legacy.example.com"]; !ok || e.InScope || e.BountyEligible {
		t.Errorf("unexpected out-of-scope legacy.example.com entry: %+v", e)
	}

	// Verify Markdown policy sections & bounty table.
	for _, want := range []string{
		"Markdown summary for Acme.",
		"## Scope Notes",
		"## Rules",
		"## Testing Allowed",
		"## Testing Disallowed",
		"## Qualified Vulnerabilities",
		"## Non-Qualified Vulnerabilities",
		"## Safe Harbor",
	} {
		if !strings.Contains(detail.Policy, want) {
			t.Errorf("Policy missing %q", want)
		}
	}
	if len(detail.Rewards) != 1 || detail.Rewards[0].Critical.Max != 3000 || detail.Rewards[0].Low.Min != 100 {
		t.Errorf("unexpected Rewards: %+v", detail.Rewards)
	}

	// Locked & !briefingAccessible -> ErrScopeUnavailable with empty entries.
	lockedEntries, lockedDetail, err := c.FetchScopeDetail(context.Background(), platform.Program{PlatformID: "globex/globex-private", Handle: "globex--globex-private"})
	if !errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("expected ErrScopeUnavailable for locked engagement, got %v", err)
	}
	if len(lockedEntries) != 0 {
		t.Errorf("expected empty entries when locked, got %d", len(lockedEntries))
	}
	if lockedDetail.Requirements == nil || !lockedDetail.Requirements.Cleared || !lockedDetail.Requirements.Terms {
		t.Errorf("unexpected locked Requirements: %+v", lockedDetail.Requirements)
	}

	// 404 returns error (not ErrScopeUnavailable).
	if _, _, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "missing--none"}); err == nil || errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("expected non-unavailable error for 404, got %v", err)
	}
}

func TestRateLimitsAuth401RefreshAndCheckpointRollback(t *testing.T) {
	t.Run("429 and 5xx retry politely and 401 refreshes once", func(t *testing.T) {
		var engCalls, tokenCalls atomic.Int32
		expFuture := time.Now().Add(time.Hour).Unix()
		oldAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture)
		newAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture+600)
		refreshTok := makeTestJWT(t, "Refresh", "sample_user", expFuture+3600)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/engagements":
				n := engCalls.Add(1)
				switch n {
				case 1:
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				case 2:
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				case 3:
					w.WriteHeader(http.StatusUnauthorized)
					return
				default:
					if r.Header.Get("Authorization") != "Bearer "+newAccess {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write(readFixture(t, "engagements_p2.json"))
				}
			case "/protocol/openid-connect/token":
				tokenCalls.Add(1)
				_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: newAccess, RefreshToken: refreshTok, ExpiresIn: 300})
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, IDURL: srv.URL, Token: oldAccess})
		c.setTokens(oldAccess, refreshTok)
		c.http = fastTestHTTPClient(srv.URL, c.jar)

		listing, err := c.ListPrograms(context.Background())
		if err != nil {
			t.Fatalf("ListPrograms: %v", err)
		}
		if len(listing.Programs) != 2 || tokenCalls.Load() != 1 {
			t.Fatalf("unexpected programs=%d tokenCalls=%d", len(listing.Programs), tokenCalls.Load())
		}
		reqs, limited := c.Stats()
		if reqs < 4 || limited != 1 {
			t.Errorf("unexpected Stats: reqs=%d limited=%d", reqs, limited)
		}
	})

	t.Run("401 without refresh marks token credential stuck", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "expired-access"})
		if err := c.KeepAlive(context.Background()); !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("expected ErrSessionExpired, got %v", err)
		}
		creds := c.Credentials()
		if len(creds) != 1 || !creds[0].Stuck || creds[0].Failure == "" {
			t.Errorf("expected stuck refused credential, got %+v", creds)
		}
	})

	t.Run("browserSignIn protects sessionjar with Checkpoint/Rollback", func(t *testing.T) {
		dir := t.TempDir()
		jarPath := filepath.Join(dir, "gobugfree.json")
		loginState := filepath.Join(dir, "gobugfree-login.json")

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(readFixture(t, "settings_ok.json"))
		}))
		defer srv.Close()

		u, _ := url.Parse(srv.URL)
		jar, err := sessionjar.Open(jarPath, u.Hostname())
		if err != nil {
			t.Fatal(err)
		}

		c := newTestClient(t, Options{
			BaseURL:    srv.URL,
			IDURL:      srv.URL,
			Email:      "sample@example.com",
			Password:   "secret",
			Jar:        jar,
			LoginState: loginState,
			WebHost:    weblogin.NewHost(weblogin.Chrome{}),
		})
		c.seedBaseCookies([]*http.Cookie{{Name: sessionCookieName, Value: "working-session-cookie", Path: "/"}})
		c.setTokens("working-access", "working-refresh")

		c.browserLoginFn = func(ctx context.Context) error {
			c.seedBaseCookies([]*http.Cookie{{Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1}})
			c.setTokens("", "")
			return errors.New("CAPTCHA required on login page")
		}

		c.authMu.Lock()
		err = c.browserSignInLocked(context.Background())
		c.authMu.Unlock()
		if err == nil {
			t.Fatal("expected failed browser login error")
		}
		if !c.hasSessionCookie() {
			t.Fatal("expected sessionjar rollback to restore session cookie")
		}
		gotCookie := ""
		for _, ck := range jar.Cookies(u) {
			if ck.Name == sessionCookieName {
				gotCookie = ck.Value
			}
		}
		if gotCookie != "working-session-cookie" {
			t.Errorf("restored cookie = %q, want working-session-cookie", gotCookie)
		}
		a, r := c.tokens()
		if a != "working-access" || r != "working-refresh" {
			t.Errorf("restored tokens = (%q, %q), want working tokens", a, r)
		}
	})

	t.Run("deviceFlowLogin exchanges device code for bearer and refresh tokens", func(t *testing.T) {
		expFuture := time.Now().Add(time.Hour).Unix()
		newAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture)
		newRefresh := makeTestJWT(t, "Refresh", "sample_user", expFuture+3600)
		var pollCount atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/settings":
				if r.Header.Get("Authorization") == "Bearer "+newAccess {
					_, _ = w.Write(readFixture(t, "settings_ok.json"))
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Login</body></html>"))
			case "/protocol/openid-connect/auth/device":
				_ = json.NewEncoder(w).Encode(deviceAuthResponse{
					DeviceCode:              "dev-code-123",
					UserCode:                "ABCD-EFGH",
					VerificationURI:         "https://id.example.com/device",
					VerificationURIComplete: "https://id.example.com/device?user_code=ABCD-EFGH",
					ExpiresIn:               60,
					Interval:                1,
				})
			case "/protocol/openid-connect/token":
				if pollCount.Add(1) == 1 {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(tokenResponse{
					AccessToken:  newAccess,
					RefreshToken: newRefresh,
					ExpiresIn:    300,
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{
			BaseURL:  srv.URL,
			IDURL:    srv.URL,
			Email:    "sample@example.com",
			Password: "secret",
			WebHost:  weblogin.NewHost(weblogin.Chrome{}),
		})
		var sawVerifyURL string
		c.deviceLoginFn = func(_ context.Context, verifyURL string) error {
			sawVerifyURL = verifyURL
			return nil
		}

		if err := c.deviceFlowLogin(context.Background()); err != nil {
			t.Fatalf("deviceFlowLogin: %v", err)
		}
		if sawVerifyURL != "https://id.example.com/device?user_code=ABCD-EFGH" {
			t.Errorf("unexpected verifyURL: %q", sawVerifyURL)
		}
		gotA, gotR := c.tokens()
		if gotA != newAccess || gotR != newRefresh {
			t.Errorf("got tokens (%q, %q), want (%q, %q)", gotA, gotR, newAccess, newRefresh)
		}
		if ok, _, err := c.sessionCheck(context.Background()); err != nil || !ok {
			t.Fatalf("expected sessionCheck to succeed with obtained Bearer token, ok=%v err=%v", ok, err)
		}
	})
}

func TestInvitesReportsAndStats(t *testing.T) {
	t.Run("unauthenticated invites and reports return ErrNoWebLogin", func(t *testing.T) {
		c := newTestClient(t, Options{PublicOnly: true})
		if _, err := c.ListInvites(context.Background()); !errors.Is(err, platform.ErrNoWebLogin) {
			t.Fatalf("ListInvites: got %v, want ErrNoWebLogin", err)
		}
		if err := c.AcceptInvite(context.Background(), "globex--globex-private"); !errors.Is(err, platform.ErrNoWebLogin) {
			t.Fatalf("AcceptInvite: got %v, want ErrNoWebLogin", err)
		}
		if c.ReportsConfigured() {
			t.Fatal("expected ReportsConfigured=false in public mode")
		}
		if _, err := c.FetchReports(context.Background(), nil, 10, nil); !errors.Is(err, platform.ErrNoWebLogin) {
			t.Fatalf("FetchReports: got %v, want ErrNoWebLogin", err)
		}
	})

	t.Run("invites list+accept, reports+payouts+comments metadata-only, and stats", func(t *testing.T) {
		var accepted atomic.Bool
		var commentsCalls101, commentsCalls102, commentsCalls103 atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/writeup") {
				t.Fatalf("PRIVACY VIOLATION: fetched %s", r.URL.Path)
			}
			switch {
			case r.URL.Path == "/engagements":
				_, _ = w.Write(readFixture(t, "engagements_p2.json"))
			case r.Method == http.MethodPost && r.URL.Path == "/engagements/globex/globex-private/invitation/accept":
				accepted.Store(true)
				_, _ = w.Write([]byte(`{"state":"accepted"}`))
			case r.URL.Path == "/payouts":
				_, _ = w.Write(readFixture(t, "payouts.json"))
			case r.URL.Path == "/reports":
				_, _ = w.Write(readFixture(t, "reports_p1.json"))
			case r.URL.Path == "/reports/00000000-0000-4000-8000-000000000101/comments":
				commentsCalls101.Add(1)
				_, _ = w.Write([]byte(`{
					"items": [
						{
							"id": "c-2",
							"body": "Confirmed by triage.",
							"createdAt": "2026-10-16T09:00:00Z",
							"author": {"username": "gbf_staff", "role": "staff", "isStaff": true}
						},
						{
							"id": "c-internal",
							"internal": true,
							"body": "INTERNAL NOTE THAT MUST NEVER BE STORED",
							"createdAt": "2026-10-16T09:30:00Z",
							"author": {"username": "gbf_staff", "role": "staff"}
						},
						{
							"id": "c-private",
							"private": true,
							"body": "PRIVATE NOTE THAT MUST NEVER BE STORED",
							"createdAt": "2026-10-16T09:45:00Z",
							"author": {"username": "gbf_staff", "role": "staff"}
						},
						{
							"id": "c-1",
							"body": "  Attached PoC verification steps.\r\n ",
							"createdAt": "2026-10-15T15:00:00Z",
							"author": {"username": "sample_hunter", "role": "researcher", "isResearcher": true}
						}
					]
				}`))
			case r.URL.Path == "/reports/00000000-0000-4000-8000-000000000102/comments":
				commentsCalls102.Add(1)
				w.WriteHeader(http.StatusNotFound)
			case r.URL.Path == "/reports/00000000-0000-4000-8000-000000000103/comments":
				commentsCalls103.Add(1)
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"status":403,"message":"forbidden"}`))
			case r.URL.Path == "/engagements/acme/acme-bounty":
				_, _ = w.Write(readFixture(t, "engagement_detail_acme.json"))
			case r.URL.Path == "/engagements/gone/missing":
				w.WriteHeader(http.StatusNotFound)
			default:
				t.Errorf("unexpected %s %s", r.Method, r.URL.String())
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})

		invites, err := c.ListInvites(context.Background())
		if err != nil {
			t.Fatalf("ListInvites: %v", err)
		}
		if len(invites) != 1 || invites[0].Handle != "globex--globex-private" {
			t.Fatalf("unexpected invites: %+v", invites)
		}
		if err := c.AcceptInvite(context.Background(), "globex--globex-private"); err != nil {
			t.Fatalf("AcceptInvite: %v", err)
		}
		if !accepted.Load() {
			t.Fatal("expected POST invitation/accept")
		}

		if !c.ReportsConfigured() {
			t.Fatal("expected ReportsConfigured=true")
		}
		var saved []platform.Report
		complete, err := c.FetchReports(context.Background(), nil, 50, func(_ context.Context, batch []platform.Report) error {
			saved = append(saved, batch...)
			return nil
		})
		if err != nil || !complete {
			t.Fatalf("FetchReports: complete=%v err=%v", complete, err)
		}
		if len(saved) != 3 {
			t.Fatalf("got %d reports, want 3", len(saved))
		}
		byKey := map[string]platform.Report{}
		for _, r := range saved {
			byKey[r.Key] = r
		}
		r1 := byKey["00000000-0000-4000-8000-000000000101"]
		if r1.ProgramHandle != "acme--acme-bounty" || r1.State != platform.ReportAccepted ||
			r1.Severity != platform.SeverityMedium || r1.SubmittedSeverity != platform.SeverityHigh || !r1.SeverityChanged ||
			r1.CVSS == nil || *r1.CVSS != 6.1 || !r1.Detailed {
			t.Errorf("unexpected report 101: %+v", r1)
		}
		if !r1.PaymentsKnown || len(r1.Payments) != 1 || r1.Payments[0].Amount != 1000 || r1.Payments[0].Currency != "CHF" {
			t.Errorf("unexpected report 101 payments: %+v", r1.Payments)
		}
		if r1.Comments != 2 || len(r1.Events) != 2 {
			t.Fatalf("unexpected report 101 events: comments=%d events=%+v", r1.Comments, r1.Events)
		}
		if r1.Events[0].Kind != platform.EventCommentYou || r1.Events[0].Author != "sample_hunter" || r1.Events[0].AuthorRole != platform.EventRoleYou || r1.Events[0].Body != "Attached PoC verification steps." || r1.Events[0].ExternalID != "c-1" {
			t.Errorf("unexpected r1.Events[0]: %+v", r1.Events[0])
		}
		if r1.Events[1].Kind != platform.EventCommentProgram || r1.Events[1].Author != "gbf_staff" || r1.Events[1].AuthorRole != platform.EventRoleStaff || r1.Events[1].Body != "Confirmed by triage." || r1.Events[1].ExternalID != "c-2" {
			t.Errorf("unexpected r1.Events[1]: %+v", r1.Events[1])
		}
		if r1.LastHunterActivityAt == nil || !r1.LastHunterActivityAt.Equal(time.Date(2026, 10, 15, 15, 0, 0, 0, time.UTC)) {
			t.Errorf("unexpected r1 LastHunterActivityAt: %v", r1.LastHunterActivityAt)
		}
		if r1.LastProgramActivityAt == nil || !r1.LastProgramActivityAt.Equal(time.Date(2026, 10, 16, 9, 0, 0, 0, time.UTC)) {
			t.Errorf("unexpected r1 LastProgramActivityAt: %v", r1.LastProgramActivityAt)
		}

		// 102 (404) and 103 (403) fall back gracefully with Detailed=true and 0 events.
		r2 := byKey["00000000-0000-4000-8000-000000000102"]
		if r2.State != platform.ReportDuplicate || !r2.Detailed || len(r2.Events) != 0 {
			t.Errorf("unexpected report 102: %+v", r2)
		}
		r3 := byKey["00000000-0000-4000-8000-000000000103"]
		if r3.State != platform.ReportNotApplicable || !r3.Detailed || len(r3.Events) != 0 {
			t.Errorf("unexpected report 103: %+v", r3)
		}
		if commentsCalls101.Load() != 1 || commentsCalls102.Load() != 1 || commentsCalls103.Load() != 1 {
			t.Fatalf("unexpected comment call counts: 101=%d 102=%d 103=%d", commentsCalls101.Load(), commentsCalls102.Load(), commentsCalls103.Load())
		}

		// Re-run with known marker for 101 and maxDetails=1: 101 skipped (known), 102 fetched (newest remaining), 103 capped (maxDetails=1).
		var second []platform.Report
		complete, err = c.FetchReports(context.Background(), map[string]string{r1.Key: r1.Marker}, 1, func(_ context.Context, batch []platform.Report) error {
			second = append(second, batch...)
			return nil
		})
		if err != nil || !complete {
			t.Fatalf("FetchReports(known, maxDetails=1): complete=%v err=%v", complete, err)
		}
		byKey2 := map[string]platform.Report{}
		for _, r := range second {
			byKey2[r.Key] = r
		}
		if byKey2[r1.Key].Detailed {
			t.Errorf("expected known report 101 Detailed=false")
		}
		if !byKey2[r2.Key].Detailed {
			t.Errorf("expected report 102 Detailed=true")
		}
		if byKey2[r3.Key].Detailed {
			t.Errorf("expected maxDetails-gated report 103 Detailed=false")
		}
		if commentsCalls101.Load() != 1 || commentsCalls102.Load() != 2 || commentsCalls103.Load() != 1 {
			t.Fatalf("unexpected second-run comment calls: 101=%d 102=%d 103=%d", commentsCalls101.Load(), commentsCalls102.Load(), commentsCalls103.Load())
		}

		// StatsFetcher
		statsMap := map[string]platform.ProgramStats{}
		err = c.FetchProgramStats(context.Background(), []string{"acme--acme-bounty", "gone--missing"}, func(_ []string, st map[string]platform.ProgramStats) error {
			for k, v := range st {
				statsMap[k] = v
			}
			return nil
		})
		if err != nil {
			t.Fatalf("FetchProgramStats: %v", err)
		}
		st, ok := statsMap["acme--acme-bounty"]
		if !ok {
			t.Fatal("expected stats for acme--acme-bounty")
		}
		if st.HackersThanked == nil || *st.HackersThanked != 2 || st.Hunters == nil || *st.Hunters != 2 {
			t.Errorf("unexpected HackersThanked/Hunters: %v / %v", st.HackersThanked, st.Hunters)
		}
		if st.Currency != "CHF" || len(st.Rewards) != 1 {
			t.Errorf("unexpected Currency/Rewards: %q / %+v", st.Currency, st.Rewards)
		}
		if st.Profile.Introduction == "" || st.Profile.InScope == "" || st.Profile.OutScope == "" {
			t.Errorf("unexpected empty Profile fields: %+v", st.Profile)
		}
		if st.Facts == nil || st.Facts.SafeHarbor != "full" || st.Requirements == nil || !st.Requirements.IDVerified || !st.Requirements.Terms {
			t.Errorf("unexpected Facts/Requirements: %+v / %+v", st.Facts, st.Requirements)
		}
		if _, exists := statsMap["gone--missing"]; exists {
			t.Error("expected missing program to be skipped in statsMap")
		}
	})
}

func TestPublicListingPausedBadge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/public/engagements" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{
			"items": [
				{
					"orgSlug": "acme",
					"orgName": "Acme AG",
					"slug": "acme-paused",
					"title": "Acme Paused",
					"kind": "bug_bounty",
					"locked": true,
					"badges": [{"text": "Paused", "color": "gray"}]
				},
				{
					"orgSlug": "globex",
					"orgName": "Globex GmbH",
					"slug": "globex-open",
					"title": "Globex Open",
					"kind": "bug_bounty",
					"locked": false,
					"badges": [{"text": "Increased Bounties", "color": "green"}]
				}
			]
		}`))
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})
	listing, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if len(listing.Programs) != 2 {
		t.Fatalf("got %d programs, want 2", len(listing.Programs))
	}
	if listing.Programs[0].State != platform.StatePaused {
		t.Errorf("expected StatePaused from badge, got %q", listing.Programs[0].State)
	}
	if listing.Programs[1].State != platform.StateOpen {
		t.Errorf("expected StateOpen, got %q", listing.Programs[1].State)
	}
}

func TestAuthenticatedSSREnrichmentAndFallbacks(t *testing.T) {
	t.Run("merges SSR HTML when authenticated JSON has empty scope/bounty/program", func(t *testing.T) {
		var authHTMLHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/engagements/acme/acme-bounty" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				authHTMLHits.Add(1)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(readFixture(t, "engagement_detail_acme.html"))
				return
			}
			_, _ = w.Write([]byte(`{
				"orgSlug": "acme",
				"orgName": "Acme JSON Org",
				"slug": "acme-bounty",
				"title": "Acme JSON Title",
				"kind": "bug_bounty",
				"status": "active",
				"requiredVerificationLevel": "background_check",
				"locked": false,
				"briefingAccessible": true,
				"ndaRequired": true,
				"leaderboard": [{"rank": 1, "handle": "hunter1", "points": 50}]
			}`))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
		entries, detail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "acme--acme-bounty"})
		if err != nil {
			t.Fatalf("FetchScopeDetail: %v", err)
		}
		if authHTMLHits.Load() != 1 {
			t.Errorf("expected 1 authenticated HTML fetch, got %d", authHTMLHits.Load())
		}
		if len(entries) == 0 {
			t.Fatal("expected merged scope entries from SSR HTML")
		}
		if len(detail.Rewards) != 1 || detail.Rewards[0].Critical.Max != 3000 {
			t.Errorf("expected merged bounty table, got %+v", detail.Rewards)
		}
		// Preserves JSON-authoritative fields without overwriting.
		if detail.Requirements == nil || !detail.Requirements.Cleared || !detail.Requirements.Terms {
			t.Errorf("expected JSON background_check+NDA requirements preserved, got %+v", detail.Requirements)
		}
		if detail.Facts == nil || detail.Facts.SafeHarbor != "full" {
			t.Errorf("expected SafeHarbor from SSR HTML, got %+v", detail.Facts)
		}

		// StatsFetcher also benefits from merged leaderboard + SSR profile/rewards.
		statsMap := map[string]platform.ProgramStats{}
		err = c.FetchProgramStats(context.Background(), []string{"acme--acme-bounty"}, func(_ []string, m map[string]platform.ProgramStats) error {
			for k, v := range m {
				statsMap[k] = v
			}
			return nil
		})
		if err != nil {
			t.Fatalf("FetchProgramStats: %v", err)
		}
		st := statsMap["acme--acme-bounty"]
		if st.HackersThanked == nil || *st.HackersThanked != 1 || st.Currency != "CHF" || st.Profile.FAQ == "" {
			t.Errorf("unexpected merged ProgramStats: %+v", st)
		}
	})

	t.Run("falls back to public SSR HTML when authenticated HTML redirects to Keycloak", func(t *testing.T) {
		var publicHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/engagements/acme/acme-bounty":
				if strings.Contains(r.Header.Get("Accept"), "text/html") {
					w.Header().Set("Location", "https://id.example.com/auth")
					w.WriteHeader(http.StatusFound)
					return
				}
				_, _ = w.Write([]byte(`{"orgSlug":"acme","slug":"acme-bounty","kind":"bug_bounty","locked":false}`))
			case "/public/engagements/acme/acme-bounty":
				publicHits.Add(1)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write(readFixture(t, "engagement_detail_acme.html"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
		entries, detail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "acme--acme-bounty"})
		if err != nil {
			t.Fatalf("FetchScopeDetail: %v", err)
		}
		if publicHits.Load() != 1 || len(entries) == 0 || len(detail.Rewards) != 1 {
			t.Fatalf("expected public fallback merge, publicHits=%d entries=%d rewards=%d",
				publicHits.Load(), len(entries), len(detail.Rewards))
		}
		if creds := c.Credentials(); len(creds) != 1 || creds[0].Stuck || creds[0].Failure != "" {
			t.Errorf("expected credential to stay healthy after public fallback, got %+v", creds)
		}
	})

	t.Run("getHTML in authenticated mode refreshes once on Keycloak login form", func(t *testing.T) {
		expFuture := time.Now().Add(time.Hour).Unix()
		oldAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture)
		newAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture+600)
		refreshTok := makeTestJWT(t, "Refresh", "sample_user", expFuture+3600)

		var tokenCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/engagements/acme/acme-bounty":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if r.Header.Get("Authorization") != "Bearer "+newAccess {
					_, _ = w.Write([]byte(`<html><body><form action="https://id.example.com/protocol/openid-connect/auth"></form></body></html>`))
					return
				}
				_, _ = w.Write(readFixture(t, "engagement_detail_acme.html"))
			case "/protocol/openid-connect/token":
				tokenCalls.Add(1)
				_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: newAccess, RefreshToken: refreshTok, ExpiresIn: 300})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, IDURL: srv.URL, Token: oldAccess})
		c.setTokens(oldAccess, refreshTok)
		body, err := c.getHTML(context.Background(), "/engagements/acme/acme-bounty")
		if err != nil {
			t.Fatalf("getHTML: %v", err)
		}
		if tokenCalls.Load() != 1 || !strings.Contains(string(body), "data-program-scope") {
			t.Errorf("unexpected tokenCalls=%d or body", tokenCalls.Load())
		}
	})

	t.Run("supports alternate JSON key aliases without SSR call", func(t *testing.T) {
		var htmlHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				htmlHits.Add(1)
			}
			_, _ = w.Write([]byte(`{
				"orgSlug": "acme",
				"slug": "acme-bounty",
				"kind": "bug_bounty",
				"locked": false,
				"scopeEntries": [{"target": "api.example.com", "assetType": "api", "inScope": true}],
				"bountyLevels": [{"severity": "high", "min": 500, "max": 1000, "currency": "CHF"}],
				"program": {
					"rules": "Follow disclosure rules.",
					"safeHarbor": "Authorized research is permitted.",
					"testAccounts": [{
						"description": "Demo portal login",
						"accessRightsDescription": "Standard user",
						"username": "DemoUser",
						"password": "demo-pass"
					}]
				}
			}`))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
		entries, detail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "acme--acme-bounty"})
		if err != nil {
			t.Fatalf("FetchScopeDetail: %v", err)
		}
		if htmlHits.Load() != 0 {
			t.Errorf("expected no SSR HTML call when JSON aliases populated data, got %d", htmlHits.Load())
		}
		if len(entries) != 1 || entries[0].Identifier != "api.example.com" || entries[0].AssetType != scope.AssetAPI {
			t.Errorf("unexpected entries: %+v", entries)
		}
		if len(detail.Rewards) != 1 || detail.Rewards[0].High.Max != 1000 ||
			!strings.Contains(detail.Policy, "Follow disclosure rules.") ||
			!strings.Contains(detail.Policy, "## Safe Harbor") ||
			!strings.Contains(detail.Policy, "## Access Data & Test Accounts") ||
			!strings.Contains(detail.Policy, "DemoUser") ||
			!strings.Contains(detail.Policy, "demo-pass") {
			t.Errorf("unexpected detail: %+v", detail)
		}
	})

	t.Run("triggers SSR when auth JSON has scope and bounty but lacks safeHarbor or accessData", func(t *testing.T) {
		var authHTMLHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/engagements/acme/acme-bounty" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if strings.Contains(r.Header.Get("Accept"), "text/html") {
				authHTMLHits.Add(1)
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<section>
						<h2>Access Data and Test Accounts</h2>
						<h3>Staging Portal</h3>
						<pre>username: DemoUser
password: demo-pass</pre>
					</section>
					<section>
						<h2>Safe Harbor</h2>
						<p>Authorized research in scope is covered.</p>
					</section>
					<section>
						<h2>Testing Environment</h2>
						<p>Use staging at *.example.net only.</p>
					</section>
				</body></html>`))
				return
			}
			_, _ = w.Write([]byte(`{
				"orgSlug": "acme",
				"slug": "acme-bounty",
				"kind": "bug_bounty",
				"locked": false,
				"scope": [{"pattern": "app.example.com", "kind": "web", "inScope": true}],
				"bounty": [{"severity": "high", "min": 500, "max": 1000, "currency": "CHF"}],
				"program": {"rulesText": "JSON rules."}
			}`))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
		entries, detail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "acme--acme-bounty"})
		if err != nil {
			t.Fatalf("FetchScopeDetail: %v", err)
		}
		if authHTMLHits.Load() != 1 {
			t.Fatalf("expected SSR HTML fetch when safeHarbor/accessData missing, got %d hits", authHTMLHits.Load())
		}
		if len(entries) != 1 || entries[0].Identifier != "app.example.com" {
			t.Errorf("unexpected scope entries: %+v", entries)
		}
		if detail.Facts == nil || detail.Facts.SafeHarbor != "full" {
			t.Errorf("expected SafeHarbor=full from SSR merge, got %+v", detail.Facts)
		}
		for _, want := range []string{
			"## Rules",
			"JSON rules.",
			"## Access Data & Test Accounts",
			"### Staging Portal",
			"username: DemoUser",
			"password: demo-pass",
			"## Safe Harbor",
			"Authorized research in scope is covered.",
			"## Testing Environment",
			"Use staging at *.example.net only.",
		} {
			if !strings.Contains(detail.Policy, want) {
				t.Errorf("Policy missing %q:\n%s", want, detail.Policy)
			}
		}
	})
}

func TestFlexibleTextMergeAndStatsProfile(t *testing.T) {
	t.Run("flexibleText accepts string, string slice, credential cards, and nested objects", func(t *testing.T) {
		var s struct {
			Str   flexibleText `json:"str"`
			Slice flexibleText `json:"slice"`
			Card  flexibleText `json:"card"`
			Cards flexibleText `json:"cards"`
			Nest  flexibleText `json:"nest"`
			Empty flexibleText `json:"empty"`
		}
		raw := `{
			"str": "  DemoUser / demo-pass  ",
			"slice": ["line 1", "", "  line 2  "],
			"card": {"username": "DemoUser", "password": "demo-pass", "description": "Admin", "accessRightsDescription": "Full"},
			"cards": [{"username": "UserA", "password": "pwA"}, {"username": "UserB", "password": "pwB"}],
			"nest": {"env": "staging", "endpoints": ["https://api.example.net"]},
			"empty": []
		}`
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if s.Str != "DemoUser / demo-pass" {
			t.Errorf("Str = %q", s.Str)
		}
		if s.Slice != "line 1\nline 2" {
			t.Errorf("Slice = %q", s.Slice)
		}
		for _, want := range []string{"```", "description: Admin", "accessRightsDescription: Full", "username: DemoUser", "password: demo-pass"} {
			if !strings.Contains(string(s.Card), want) {
				t.Errorf("Card missing %q: %q", want, s.Card)
			}
		}
		if !strings.Contains(string(s.Cards), "UserA") || !strings.Contains(string(s.Cards), "UserB") {
			t.Errorf("Cards = %q", s.Cards)
		}
		if !strings.Contains(string(s.Nest), "```json") || !strings.Contains(string(s.Nest), "https://api.example.net") {
			t.Errorf("Nest = %q", s.Nest)
		}
		if s.Empty != "" {
			t.Errorf("Empty = %q, want empty", s.Empty)
		}
	})

	t.Run("mergeEngagementDetail deduplicates ExtraSections and stats keeps SafeHarbor/AccessData out of FAQ", func(t *testing.T) {
		dst := engagementDetailJSON{
			AccessData: "DemoUser / demo-pass",
			SafeHarbor: "Top-level safe harbor",
			RulesText:  "Top-level rules",
			Notes:      "Top-level notes",
			Program: programBodyJSON{
				Procedure: []string{"Step 1"},
				ExtraSections: []extraSectionJSON{
					{Heading: "Lab Setup", Body: "JSON lab setup"},
				},
			},
		}
		normalizeEngagementDetail(&dst)
		src := engagementDetailJSON{
			Program: programBodyJSON{
				AccessData: "SSR access ignored because dst populated",
				ExtraSections: []extraSectionJSON{
					{Heading: "  lab setup ", Body: "Duplicate SSR lab setup"},
					{Heading: "Custom FAQ", Body: "SSR custom faq"},
				},
			},
		}
		mergeEngagementDetail(&dst, src)

		if string(dst.Program.AccessData) != "DemoUser / demo-pass" {
			t.Errorf("AccessData = %q", dst.Program.AccessData)
		}
		if dst.Program.SafeHarbor != "Top-level safe harbor" || dst.Program.RulesText != "Top-level rules" || dst.Program.Notes != "Top-level notes" {
			t.Errorf("normalized top-level fields missing: %+v", dst.Program)
		}
		if len(dst.Program.ExtraSections) != 2 || dst.Program.ExtraSections[0].Body != "JSON lab setup" || dst.Program.ExtraSections[1].Heading != "Custom FAQ" {
			t.Errorf("unexpected ExtraSections: %+v", dst.Program.ExtraSections)
		}

		st, ok := convertProgramStats(dst, false)
		if !ok {
			t.Fatal("expected convertProgramStats ok=true")
		}
		if st.Facts == nil || st.Facts.SafeHarbor != "full" {
			t.Errorf("unexpected Facts: %+v", st.Facts)
		}
		if strings.Contains(st.Profile.FAQ, "Safe harbor") || strings.Contains(st.Profile.FAQ, "DemoUser") {
			t.Errorf("FAQ should not duplicate SafeHarbor or AccessData: %q", st.Profile.FAQ)
		}
		if !strings.Contains(st.Profile.FAQ, "Step 1") || !strings.Contains(st.Profile.FAQ, "Top-level notes") {
			t.Errorf("unexpected FAQ: %q", st.Profile.FAQ)
		}
	})
}

func TestKeepAlivePostRenewFailureRecordsRefused(t *testing.T) {
	expFuture := time.Now().Add(time.Hour).Unix()
	oldAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture)
	newAccess := makeTestJWT(t, "Bearer", "sample_user", expFuture+600)
	refreshTok := makeTestJWT(t, "Refresh", "sample_user", expFuture+3600)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/settings":
			if r.Header.Get("Authorization") != "Bearer "+newAccess {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			// Post-renew settings lacks userId/handle -> sessionCheck returns ok=false.
			_, _ = w.Write([]byte(`{}`))
		case "/protocol/openid-connect/token":
			_ = json.NewEncoder(w).Encode(tokenResponse{
				AccessToken:  newAccess,
				RefreshToken: refreshTok,
				ExpiresIn:    300,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{
		BaseURL:  srv.URL,
		IDURL:    srv.URL,
		Email:    "sample@example.com",
		Password: "secret",
		WebHost:  weblogin.NewHost(weblogin.Chrome{}),
	})
	c.setTokens(oldAccess, refreshTok)

	err := c.KeepAlive(context.Background())
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("KeepAlive: got %v, want ErrSessionExpired", err)
	}
	creds := c.Credentials()
	if len(creds) != 1 || creds[0].Failure == "" || creds[0].LastFail == nil {
		t.Fatalf("expected Failure and LastFail recorded after post-renew sessionCheck failure, got %+v", creds)
	}
}

func TestMatchPayoutsDuplicateTitles(t *testing.T) {
	items := []reportItemJSON{
		{ID: "r1", Title: "XSS in search", OrgSlug: "acme", EngagementSlug: "acme-bounty", EngagementTitle: "Acme Bug Bounty"},
		{ID: "r2", Title: "XSS in search", OrgSlug: "globex", EngagementSlug: "globex-private", EngagementTitle: "Globex Private"},
		{ID: "r3", Title: "Unique SSRF", OrgSlug: "acme", EngagementSlug: "acme-bounty", EngagementTitle: "Acme Bug Bounty"},
		{ID: "r4", Title: "IDOR in billing", OrgSlug: "acme", EngagementSlug: "acme-bounty", EngagementTitle: "Acme Bug Bounty"},
		{ID: "r5", Title: "IDOR in billing", OrgSlug: "globex", EngagementSlug: "globex-private", EngagementTitle: "Globex Private"},
	}
	payouts := []payoutEntry{
		// Ambiguous duplicate title without reportId or program -> must NOT cross-assign.
		{Title: "XSS in search", Payment: platform.ReportPayment{Ref: "p-ambig", Amount: 500, Currency: "CHF"}},
		// Duplicate title scoped by program name -> assigns only to r2.
		{Title: "XSS in search", ProgramName: "Globex Private", Payment: platform.ReportPayment{Ref: "p-scoped", Amount: 750, Currency: "CHF"}},
		// Unique title without reportId -> assigns to r3.
		{Title: "Unique SSRF", Payment: platform.ReportPayment{Ref: "p-unique", Amount: 1200, Currency: "CHF"}},
		// r4 matched by ID, leaving r5 as unique unmatched report with "IDOR in billing".
		{ReportID: "r4", Title: "IDOR in billing", Payment: platform.ReportPayment{Ref: "p-id", Amount: 400, Currency: "CHF"}},
		{Title: "IDOR in billing", Payment: platform.ReportPayment{Ref: "p-rem", Amount: 600, Currency: "CHF"}},
	}

	got := matchPayouts(items, payouts)
	if len(got["r1"]) != 0 {
		t.Errorf("expected r1 to receive 0 payouts, got %+v", got["r1"])
	}
	if len(got["r2"]) != 1 || got["r2"][0].Ref != "p-scoped" {
		t.Errorf("expected r2 to receive p-scoped only, got %+v", got["r2"])
	}
	if len(got["r3"]) != 1 || got["r3"][0].Ref != "p-unique" {
		t.Errorf("expected r3 to receive p-unique, got %+v", got["r3"])
	}
	if len(got["r4"]) != 1 || got["r4"][0].Ref != "p-id" {
		t.Errorf("expected r4 to receive p-id, got %+v", got["r4"])
	}
	if len(got["r5"]) != 1 || got["r5"][0].Ref != "p-rem" {
		t.Errorf("expected r5 to receive p-rem, got %+v", got["r5"])
	}
}

func fastTestHTTPClient(baseRaw string, jar http.CookieJar) *httpclient.Client {
	u, _ := url.Parse(baseRaw)
	return httpclient.New(httpclient.Options{
		RatePerSecond: 100,
		Burst:         5,
		Jar:           jar,
		RedirectHosts: []string{u.Host},
		Sleep:         func(context.Context, time.Duration) error { return nil },
	})
}

func TestAcceptTerms(t *testing.T) {
	t.Run("unauthenticated returns ErrNoWebLogin", func(t *testing.T) {
		c := newTestClient(t, Options{PublicOnly: true})
		if err := c.AcceptTerms(context.Background(), "acme--acme-bounty"); !errors.Is(err, platform.ErrNoWebLogin) {
			t.Fatalf("AcceptTerms: got %v, want ErrNoWebLogin", err)
		}
	})

	t.Run("Bearer token JSON POST succeeds", func(t *testing.T) {
		var jsonPosts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-bounty/rules/accept" {
				if r.Header.Get("Authorization") != "Bearer sample-access" {
					t.Errorf("unexpected auth header %q", r.Header.Get("Authorization"))
				}
				jsonPosts.Add(1)
				_, _ = w.Write([]byte(`{"rulesAccepted":true}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
		if err := c.AcceptTerms(context.Background(), "acme--acme-bounty"); err != nil {
			t.Fatalf("AcceptTerms: %v", err)
		}
		if jsonPosts.Load() != 1 {
			t.Fatalf("expected 1 JSON POST, got %d", jsonPosts.Load())
		}
	})

	t.Run("Bearer JSON 405/415/403/400/422 falls back to HTML CSRF form and accepts 302/303", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			jsonCode int
			postCode int
		}{
			{"405 to 303", http.StatusMethodNotAllowed, http.StatusSeeOther},
			{"415 to 302", http.StatusUnsupportedMediaType, http.StatusFound},
			{"403 to 200", http.StatusForbidden, http.StatusOK},
			{"400 to 200", http.StatusBadRequest, http.StatusOK},
			{"422 to 303", http.StatusUnprocessableEntity, http.StatusSeeOther},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotToken string
				var gotContentType string
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-bounty/rules/accept":
						ct := r.Header.Get("Content-Type")
						if strings.Contains(ct, "application/json") || ct == "" && strings.Contains(r.Header.Get("Accept"), "application/json") && r.Header.Get("Accept") == "application/json" {
							w.WriteHeader(tc.jsonCode)
							return
						}
						gotContentType = ct
						if err := r.ParseForm(); err != nil {
							t.Fatal(err)
						}
						gotToken = r.PostForm.Get("csrf_token")
						if tc.postCode == http.StatusFound || tc.postCode == http.StatusSeeOther {
							w.Header().Set("Location", "/engagements/acme/acme-bounty")
						}
						w.WriteHeader(tc.postCode)
					case r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-bounty":
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write([]byte(`<!doctype html><html><body>
							<form action="/logout" method="post"><input type="hidden" name="csrf_token" value="wrong-token"></form>
							<form action="/engagements/acme/acme-bounty/rules/accept" method="post">
								<input type="hidden" name="csrf_token" value="rules-csrf-secret">
								<button type="submit">Accept</button>
							</form>
						</body></html>`))
					default:
						w.WriteHeader(http.StatusNotFound)
					}
				}))
				defer srv.Close()

				c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
				if err := c.AcceptTerms(context.Background(), "acme--acme-bounty"); err != nil {
					t.Fatalf("AcceptTerms: %v", err)
				}
				if gotToken != "rules-csrf-secret" {
					t.Errorf("csrf_token = %q, want rules-csrf-secret", gotToken)
				}
				if !strings.HasPrefix(gotContentType, "application/x-www-form-urlencoded") {
					t.Errorf("Content-Type = %q", gotContentType)
				}
			})
		}
	})

	t.Run("cookie-only session skips JSON and submits CSRF form", func(t *testing.T) {
		var posts atomic.Int32
		var gotCookie string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c, err := r.Cookie("session"); err == nil {
				gotCookie = c.Value
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-bounty":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form action="/engagements/acme/acme-bounty/rules/accept" method="post">
						<input type="hidden" name="csrf_token" value="cookie-csrf">
					</form>
				</body></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-bounty/rules/accept":
				posts.Add(1)
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				if r.PostForm.Get("csrf_token") != "cookie-csrf" {
					t.Errorf("csrf_token = %q, want cookie-csrf", r.PostForm.Get("csrf_token"))
				}
				w.WriteHeader(http.StatusSeeOther)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "session=abc123"})
		if err := c.AcceptTerms(context.Background(), "acme--acme-bounty"); err != nil {
			t.Fatalf("AcceptTerms: %v", err)
		}
		if posts.Load() != 1 || gotCookie != "abc123" {
			t.Fatalf("posts=%d cookie=%q", posts.Load(), gotCookie)
		}
	})

	t.Run("already accepted HTML without form returns nil without POST", func(t *testing.T) {
		var posts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				posts.Add(1)
			}
			if r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-bounty" {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body><p>You have accepted the rules of engagement for this program.</p></body></html>`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "session=abc123"})
		if err := c.AcceptTerms(context.Background(), "acme--acme-bounty"); err != nil {
			t.Fatalf("AcceptTerms: %v", err)
		}
		if posts.Load() != 0 {
			t.Fatalf("expected 0 POSTs when already accepted, got %d", posts.Load())
		}
	})

	t.Run("Bearer POST 303 redirect succeeds directly and via followed engagement HTML", func(t *testing.T) {
		var gets, posts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-bounty/rules/accept" {
				posts.Add(1)
				w.Header().Set("Location", "/engagements/acme/acme-bounty")
				w.WriteHeader(http.StatusSeeOther)
				return
			}
			if r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-bounty" {
				gets.Add(1)
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body><p>You have accepted the rules of engagement for this program.</p></body></html>`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
		if err := c.AcceptTerms(context.Background(), "acme--acme-bounty"); err != nil {
			t.Fatalf("AcceptTerms (followed 303): %v", err)
		}
		if posts.Load() != 1 || gets.Load() != 1 {
			t.Fatalf("followed 303: posts=%d gets=%d, want 1/1", posts.Load(), gets.Load())
		}

		// Non-followed 303 (stopped by RedirectHosts guard) also succeeds without HTML fallback.
		posts.Store(0)
		gets.Store(0)
		srvDirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-bounty/rules/accept" {
				posts.Add(1)
				w.Header().Set("Location", "https://outside.example/redirected")
				w.WriteHeader(http.StatusSeeOther)
				return
			}
			gets.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srvDirect.Close()

		c2 := newTestClient(t, Options{BaseURL: srvDirect.URL, Token: "sample-access"})
		if err := c2.AcceptTerms(context.Background(), "acme--acme-bounty"); err != nil {
			t.Fatalf("AcceptTerms (direct 303): %v", err)
		}
		if posts.Load() != 1 || gets.Load() != 0 {
			t.Fatalf("direct 303: posts=%d gets=%d, want 1/0", posts.Load(), gets.Load())
		}
	})

	t.Run("Bearer POST 200 HTML or 404 falls back to HTML CSRF form and keeps hidden inputs", func(t *testing.T) {
		for _, status := range []int{http.StatusOK, http.StatusNotFound} {
			var gotVersion, gotToken string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-bounty/rules/accept":
					ct := r.Header.Get("Content-Type")
					if !strings.Contains(ct, "application/x-www-form-urlencoded") {
						if status == http.StatusOK {
							w.Header().Set("Content-Type", "text/html")
							w.WriteHeader(http.StatusOK)
							_, _ = w.Write([]byte(`<!doctype html><html><body><form action="/engagements/acme/acme-bounty/rules/accept" method="post"><input type="hidden" name="csrf_token" value="pending"></form></body></html>`))
							return
						}
						w.WriteHeader(status)
						return
					}
					if err := r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					gotToken = r.PostForm.Get("csrf_token")
					gotVersion = r.PostForm.Get("rules_version")
					w.WriteHeader(http.StatusSeeOther)
				case r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-bounty":
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(`<!doctype html><html><body>
						<form action="/engagements/acme/acme-bounty/rules/accept" method="post">
							<input type="hidden" name="csrf_token" value="rules-csrf-secret">
							<input type="hidden" name="rules_version" value="v2">
						</form>
					</body></html>`))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
			err := c.AcceptTerms(context.Background(), "acme--acme-bounty")
			srv.Close()
			if err != nil {
				t.Fatalf("status %d: AcceptTerms: %v", status, err)
			}
			if gotToken != "rules-csrf-secret" || gotVersion != "v2" {
				t.Fatalf("status %d: csrf=%q version=%q", status, gotToken, gotVersion)
			}
		}
	})

	t.Run("HTML form without csrf_token still submits hidden inputs with Origin and Referer", func(t *testing.T) {
		var gotOrigin, gotReferer, gotVersion string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-vdp":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form action="/engagements/acme/acme-vdp/rules/accept" method="post">
						<input type="hidden" name="rules_version" value="v3">
						<button type="submit">Accept rules</button>
					</form>
				</body></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-vdp/rules/accept":
				gotOrigin = r.Header.Get("Origin")
				gotReferer = r.Header.Get("Referer")
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				gotVersion = r.PostForm.Get("rules_version")
				w.WriteHeader(http.StatusSeeOther)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "session=abc123"})
		if err := c.AcceptTerms(context.Background(), "acme--acme-vdp"); err != nil {
			t.Fatalf("AcceptTerms without csrf_token: %v", err)
		}
		if gotVersion != "v3" {
			t.Errorf("rules_version = %q, want v3", gotVersion)
		}
		if gotOrigin != srv.URL {
			t.Errorf("Origin = %q, want %q", gotOrigin, srv.URL)
		}
		if gotReferer != srv.URL+"/engagements/acme/acme-vdp" {
			t.Errorf("Referer = %q, want %q", gotReferer, srv.URL+"/engagements/acme/acme-vdp")
		}
	})

	t.Run("HTML form picks up meta csrf-token or _csrf input name", func(t *testing.T) {
		var gotCsrf, gotMetaToken string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-meta":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><meta name="csrf-token" content="meta-secret"></head><body>
					<form action="/engagements/acme/acme-meta/rules/accept" method="post"><button type="submit">Accept</button></form>
				</body></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-meta/rules/accept":
				_ = r.ParseForm()
				gotMetaToken = r.PostForm.Get("csrf_token")
				w.WriteHeader(http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/engagements/acme/acme-alt":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form action="/engagements/acme/acme-alt/rules/accept" method="post"><input type="hidden" name="_csrf" value="alt-secret"></form>
				</body></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/engagements/acme/acme-alt/rules/accept":
				_ = r.ParseForm()
				gotCsrf = r.PostForm.Get("_csrf")
				w.WriteHeader(http.StatusSeeOther)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, Token: "session=abc123"})
		if err := c.AcceptTerms(context.Background(), "acme--acme-meta"); err != nil {
			t.Fatalf("AcceptTerms meta: %v", err)
		}
		if gotMetaToken != "meta-secret" {
			t.Errorf("meta csrf_token = %q, want meta-secret", gotMetaToken)
		}
		if err := c.AcceptTerms(context.Background(), "acme--acme-alt"); err != nil {
			t.Fatalf("AcceptTerms _csrf: %v", err)
		}
		if gotCsrf != "alt-secret" {
			t.Errorf("_csrf = %q, want alt-secret", gotCsrf)
		}
	})
}

func TestBuildRequirementsAndScopeFixes(t *testing.T) {
	// buildRequirements behavior across auth, accessible, and locked states.
	reqAuthPending := buildRequirements(engagementDetailJSON{Locked: false, RulesAccepted: false}, true)
	if !reqAuthPending.Terms || reqAuthPending.TermsAccepted == nil || *reqAuthPending.TermsAccepted {
		t.Errorf("auth pending: %+v", reqAuthPending)
	}
	reqAuthAccepted := buildRequirements(engagementDetailJSON{Locked: false, RulesAccepted: true}, true)
	if !reqAuthAccepted.Terms || reqAuthAccepted.TermsAccepted == nil || !*reqAuthAccepted.TermsAccepted {
		t.Errorf("auth accepted: %+v", reqAuthAccepted)
	}
	reqPublic := buildRequirements(engagementDetailJSON{Locked: false, RulesAccepted: false}, false)
	if !reqPublic.Terms || reqPublic.TermsAccepted != nil {
		t.Errorf("public without HTML rules state: %+v", reqPublic)
	}
	reqLockedNDA := buildRequirements(engagementDetailJSON{Locked: true, BriefingAccessible: false, NDARequired: true}, true)
	if !reqLockedNDA.Terms || reqLockedNDA.TermsAccepted == nil || *reqLockedNDA.TermsAccepted {
		t.Errorf("locked with NDA: %+v", reqLockedNDA)
	}
	reqLocked := buildRequirements(engagementDetailJSON{Locked: true, BriefingAccessible: false, NDARequired: false}, true)
	if reqLocked.Terms || reqLocked.TermsAccepted != nil {
		t.Errorf("locked without NDA: %+v", reqLocked)
	}

	// Scope parsing fixes: "Not in Scope" / "Out of Scope" and "Abacus-ERP".
	entries := convertScopeEntries([]scopeEntryJSON{
		{ScopeEntryID: "1", Pattern: "Not in Scope", Kind: "web", InScope: true},
		{ScopeEntryID: "2", Pattern: "Out of Scope", Kind: "", InScope: true},
		{ScopeEntryID: "3", Pattern: "Abacus-ERP", Kind: "web", InScope: true},
		{ScopeEntryID: "4", Pattern: "CustomPortal", Kind: "website", InScope: true},
		{ScopeEntryID: "5", Pattern: "app.example.com", Kind: "web", InScope: true},
	}, true)
	byIdent := map[string]platform.ScopeEntry{}
	for _, e := range entries {
		byIdent[e.Identifier] = e
	}
	if e, ok := byIdent["Not in Scope"]; !ok || e.InScope || e.BountyEligible {
		t.Errorf("Not in Scope = %+v ok=%v, want InScope=false", e, ok)
	}
	if e, ok := byIdent["Out of Scope"]; !ok || e.InScope || e.BountyEligible {
		t.Errorf("Out of Scope = %+v ok=%v, want InScope=false", e, ok)
	}
	if e, ok := byIdent["Abacus-ERP"]; !ok || !e.InScope || e.AssetType != scope.AssetOther {
		t.Errorf("Abacus-ERP = %+v ok=%v, want AssetOther", e, ok)
	}
	if e, ok := byIdent["CustomPortal"]; !ok || !e.InScope || e.AssetType != scope.AssetOther {
		t.Errorf("CustomPortal = %+v ok=%v, want AssetOther", e, ok)
	}
	if e, ok := byIdent["app.example.com"]; !ok || e.AssetType != scope.AssetDomain {
		t.Errorf("app.example.com = %+v ok=%v, want AssetDomain", e, ok)
	}
}

func TestFetchReportsWithBodyAndCommentsOptions(t *testing.T) {
	var writeupCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/payouts":
			_, _ = w.Write([]byte(`[]`))
		case "/reports":
			_, _ = w.Write([]byte(`{"items":[{
				"id":"rep-101","title":"Open Redirect","orgSlug":"acme","engagementSlug":"web","engagementTitle":"Acme Web",
				"status":"triaged","severity":"medium","submittedAt":"2026-10-01T10:00:00Z","updatedAt":"2026-10-02T10:00:00Z"
			}]}`))
		case "/reports/rep-101/comments":
			_, _ = w.Write([]byte(`{"items":[{"id":"c-1","body":"Confirmed.","createdAt":"2026-10-02T10:00:00Z","author":{"username":"staff","role":"staff"}}]}`))
		case "/reports/rep-101/writeup":
			writeupCalls.Add(1)
			_, _ = w.Write([]byte(`{"description":"Redirect via next param","poc":"GET /login?next=https://example.net","impact":"Phishing"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})

	// Default context must never request /writeup.
	var def []platform.Report
	if _, err := c.FetchReports(context.Background(), nil, 10, func(_ context.Context, batch []platform.Report) error {
		def = append(def, batch...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if writeupCalls.Load() != 0 || len(def) != 1 || def[0].Body != "" || def[0].BodySynced {
		t.Fatalf("default sync fetched writeup: calls=%d report=%+v", writeupCalls.Load(), def)
	}

	// Opt-in body + no comments.
	ctx := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: false,
	})
	var optIn []platform.Report
	if _, err := c.FetchReports(ctx, nil, 10, func(_ context.Context, batch []platform.Report) error {
		optIn = append(optIn, batch...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if writeupCalls.Load() != 1 || len(optIn) != 1 {
		t.Fatalf("opt-in writeup calls=%d len=%d", writeupCalls.Load(), len(optIn))
	}
	r := optIn[0]
	if !r.BodySynced || r.Body != "Redirect via next param" || r.PoC != "GET /login?next=https://example.net" || r.Impact != "Phishing" {
		t.Fatalf("unexpected write-up: %+v", r)
	}
	if len(r.Events) != 1 || r.Events[0].Body != "" {
		t.Fatalf("expected comment body omitted when IncludeComments=false: %+v", r.Events)
	}
}
