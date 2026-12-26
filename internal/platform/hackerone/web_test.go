package hackerone

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// fakeSite is hackerone.com's website: pages carry a CSRF token for the
// session, and GraphQL answers `me`, the invitations and acceptInvitation
// for a signed-in session with its token.
type fakeSite struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	sessions map[string]bool // live session cookie values
	invites  []string        // open invitations, by team handle
	accepted []string
	fail     bool // GraphQL answers 500
	queries  []string
	authSent bool // an Authorization header reached the website
	// extra answers queries before the rest (with whether the session is
	// signed in), if it says it handles them.
	extra func(query string, vars map[string]any, signedIn bool) (any, bool)
}

func newFakeSite(t *testing.T) *fakeSite {
	f := &fakeSite{t: t, sessions: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSite) session(r *http.Request) string {
	if ck, err := r.Cookie(sessionCookie); err == nil && f.sessions[ck.Value] {
		return ck.Value
	}
	return ""
}

func (f *fakeSite) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "" {
		f.authSent = true
	}
	sess := f.session(r)
	switch r.URL.Path {
	case csrfPage:
		_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-` + sess + `"></head></html>`))
	case "/graphql":
		if r.Header.Get("X-CSRF-Token") != "tok-"+sess {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if f.fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var body struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.queries = append(f.queries, strings.Fields(body.Query)[1])
		var me any
		if sess != "" {
			me = map[string]any{"id": "Z2lkOi8v"}
		}
		if f.extra != nil {
			if out, ok := f.extra(body.Query, body.Variables, sess != ""); ok {
				_ = json.NewEncoder(w).Encode(out)
				return
			}
		}
		switch {
		case strings.HasPrefix(body.Query, "mutation AcceptSoftLaunchInvitation"):
			tok, _ := body.Variables["token"].(string)
			for i, h := range f.invites {
				if "inv-"+h == tok {
					f.accepted = append(f.accepted, h)
					f.invites = append(f.invites[:i], f.invites[i+1:]...)
					_, _ = w.Write([]byte(`{"data":{"acceptInvitation":{"was_successful":true}}}`))
					return
				}
			}
			_, _ = w.Write([]byte(`{"data":{"acceptInvitation":{"was_successful":false}}}`))
		case strings.HasPrefix(body.Query, "query PendingInvitations"), strings.HasPrefix(body.Query, "query Invitation"):
			want, _ := body.Variables["h"].(string)
			var edges []map[string]any
			for _, h := range f.invites {
				if want == "" || want == h {
					edges = append(edges, map[string]any{"node": map[string]any{"token": "inv-" + h, "expires_at": "2026-11-21T01:07:00Z",
						"team": map[string]any{"handle": h, "name": strings.ToUpper(h), "currency": "usd", "offers_bounties": true,
							"started_accepting_at": "2021-12-01T00:00:00.000Z"}}})
				}
			}
			if me != nil {
				me = map[string]any{"id": "Z2lkOi8v", "soft_launch_invitations": map[string]any{"pageInfo": map[string]any{"hasNextPage": false}, "edges": edges}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": me}})
		case strings.Contains(body.Query, "team(handle"):
			// Stats: private programs only for a signed-in session.
			h, _ := body.Variables["h0"].(string)
			var team any
			if sess != "" || !strings.HasPrefix(h, "private") {
				team = map[string]any{"handle": h, "currency": "usd", "resolved_report_count": 7}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"t0": team}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"me": me}})
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// webClient is a client of the fake API (if api isn't nil) and the fake
// website, whose login (counted in logins) starts session "s<n>" unless
// refuse says otherwise.
func webClient(t *testing.T, api *fakeAPI, site *fakeSite, logins *int, refuse error) *Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }}
	webOpts := opts
	webOpts.Jar = jar
	base := "http://127.0.0.1:1"
	if api != nil {
		base = api.srv.URL
	}
	c, err := New(Options{Username: "user", Token: "token", BaseURL: base, ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
		HTTP: httpclient.New(opts), GraphQLURL: site.srv.URL + "/graphql",
		Email: "hunter@example.com", Password: "pw", WebHTTP: httpclient.New(webOpts), Jar: jar, WebURL: site.srv.URL,
		Login: func(context.Context) error {
			*logins++
			if refuse != nil {
				return refuse
			}
			v := "s" + string(rune('0'+*logins))
			site.mu.Lock()
			site.sessions[v] = true
			site.mu.Unlock()
			u, _ := url.Parse(site.srv.URL)
			jar.SetCookies(u, []*http.Cookie{{Name: sessionCookie, Value: v, Path: "/"}})
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestListProgramsAddsInvitedPrograms(t *testing.T) {
	api, site := newFakeAPI(t), newFakeSite(t)
	site.invites = []string{"umbrella", "acme"} // acme is listed by the API already
	logins := 0
	c := webClient(t, api, site, &logins, nil)
	l, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var handles []string
	for _, p := range l.Programs {
		handles = append(handles, p.Handle)
	}
	if got := strings.Join(handles, ","); got != "acme,globex-private,initech-vdp,umbrella" || !l.Complete {
		t.Fatalf("listing %s (complete %v), want the API's three and the invited umbrella, complete", got, l.Complete)
	}
	sh := l.Programs[3]
	if !sh.Private || !sh.OffersBounty || sh.Currency != "USD" || sh.URL != "https://hackerone.com/umbrella" || sh.StartedAt == nil {
		t.Errorf("invited program %+v", sh)
	}
	if logins != 1 || site.authSent {
		t.Errorf("logins %d, API token sent to the website %v; want one login, never the token", logins, site.authSent)
	}

	// ListInvites reuses what the listing read.
	before := len(site.queries)
	inv, err := c.ListInvites(context.Background())
	if err != nil || len(inv) != 2 || inv[0].Handle != "umbrella" || len(site.queries) != before {
		t.Errorf("ListInvites = %v, %v after %d more queries; want both, none asked", inv, err, len(site.queries)-before)
	}
	if cr := c.Credentials(); len(cr) != 2 || cr[1].Name != "Website login" || cr[1].LastOK == nil {
		t.Errorf("credentials %+v, want the website login accepted", cr)
	}
}

func TestListingWithoutInvitationsIsPartial(t *testing.T) {
	api, site := newFakeAPI(t), newFakeSite(t)
	logins := 0
	c := webClient(t, api, site, &logins, nil)
	if _, err := c.ListPrograms(context.Background()); err != nil { // signs in
		t.Fatal(err)
	}
	site.fail = true
	l, err := c.ListPrograms(context.Background())
	if err != nil || l.Complete || len(l.Programs) != 3 {
		t.Errorf("with the invitations failing: %d programs, complete %v, err %v; want the API's three, not complete", len(l.Programs), l.Complete, err)
	}
}

func TestAcceptInvite(t *testing.T) {
	site := newFakeSite(t)
	site.invites = []string{"hooli", "massive-dynamic"}
	logins := 0
	c := webClient(t, nil, site, &logins, nil)
	if err := c.AcceptInvite(context.Background(), "hooli"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(site.accepted, ",") != "hooli" || strings.Join(site.invites, ",") != "massive-dynamic" {
		t.Errorf("accepted %v, open %v", site.accepted, site.invites)
	}
	if err := c.AcceptInvite(context.Background(), "hooli"); err == nil || !strings.Contains(err.Error(), "no open invitation") {
		t.Errorf("accepting again: %v, want no open invitation", err)
	}
}

func TestLapsedSessionSignsInAgain(t *testing.T) {
	site := newFakeSite(t)
	site.invites = []string{"umbrella"}
	logins := 0
	c := webClient(t, nil, site, &logins, nil)
	if _, err := c.ListInvites(context.Background()); err != nil {
		t.Fatal(err)
	}
	site.mu.Lock()
	site.sessions = map[string]bool{} // HackerOne ended it
	site.mu.Unlock()
	c.web.verifiedAt = time.Time{}
	c.invitesAt = time.Time{}
	inv, err := c.ListInvites(context.Background())
	if err != nil || len(inv) != 1 || logins != 2 {
		t.Errorf("after the session lapsed: %v, %v, %d logins; want the invitation after a second login", inv, err, logins)
	}
}

func TestRejectedLoginSticks(t *testing.T) {
	site := newFakeSite(t)
	logins := 0
	c := webClient(t, nil, site, &logins, rejected("Invalid email or password"))
	for range 2 {
		if _, err := c.ListInvites(context.Background()); err == nil {
			t.Fatal("ListInvites worked without a session")
		}
	}
	if logins != 1 {
		t.Errorf("%d logins after a rejection, want 1: a wrong password isn't retried", logins)
	}
	if cr := c.Credentials(); cr[1].Failure == "" || !cr[1].Stuck {
		t.Errorf("website login %+v, want refused for good", cr[1])
	}
}

func TestStatsUseTheSession(t *testing.T) {
	site := newFakeSite(t)
	logins := 0
	c := webClient(t, nil, site, &logins, nil)
	got := map[string]platform.ProgramStats{}
	err := c.FetchProgramStats(context.Background(), []string{"private-wayne"}, func(_ []string, s map[string]platform.ProgramStats) error {
		for k, v := range s {
			got[k] = v
		}
		return nil
	})
	if err != nil || got["private-wayne"].ResolvedReports == nil {
		t.Errorf("private program's stats: %v, %+v; want them, from the session", err, got)
	}

	// Without a website login, the same query is anonymous: nothing for
	// a private program, and no error for it.
	plain := newFakeSite(t)
	jarless, err := New(Options{Username: "user", Token: "token", StatsPerSecond: 1e6, GraphQLURL: plain.srv.URL + "/graphql",
		HTTP: httpclient.New(httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jarless.ListInvites(context.Background()); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Errorf("ListInvites without a website login: %v, want ErrNoWebLogin", err)
	}
}

func TestHackerOneBrowserLoginClicksSubmitAfterRememberMe(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}
	const secret = "JBSWY3DPEHPK3PXP"
	t.Run("submits password and 2fa by clicking submit when checkbox holds focus", func(t *testing.T) {
		var mu sync.Mutex
		var reachedHome bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in":
				if r.Form.Get("email") != "hunter@example.com" || r.Form.Get("password") != "hunter2" || r.Form.Get("remember_me") == "" {
					http.Error(w, "missing credentials", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, "/users/totp", http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form id="login-form" method="post" action="/users/sign_in">
						<input id="sign_in_email" name="email" type="email">
						<input id="sign_in_password" name="password" type="password">
						<input id="user_remember_me" name="remember_me" type="checkbox">
						<button type="submit" id="sign-in-btn">Sign in</button>
					</form>
					<script>
						// Reproduce focus moving onto the checkbox (which does not submit on Enter).
						document.getElementById('user_remember_me').addEventListener('click', function() { this.focus(); });
						document.getElementById('login-form').addEventListener('keydown', function(e) {
							if (e.key === 'Enter' && e.target.id === 'user_remember_me') e.preventDefault();
						});
					</script>
				</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/users/totp":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form id="totp-form" method="post" action="/users/totp">
						<input id="sign_in_totp_code" name="totp" type="text">
						<button type="submit" id="totp-btn">Verify</button>
					</form>
				</body></html>`))
			case r.Method == http.MethodPost && r.URL.Path == "/users/totp":
				now, before := time.Now(), time.Now().Add(-totp.Period)
				cur, _ := totp.Code(secret, now)
				prev, _ := totp.Code(secret, before)
				if r.Form.Get("totp") != cur && r.Form.Get("totp") != prev {
					http.Error(w, "bad code", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, csrfPage, http.StatusSeeOther)
			case r.URL.Path == csrfPage:
				mu.Lock()
				reachedHome = true
				mu.Unlock()
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-1"></head><body>Signed in</body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		jar, _ := cookiejar.New(nil)
		opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }, Jar: jar}
		host := weblogin.NewHost(weblogin.Chrome{Headless: true})
		defer func() { _ = host.Close() }()
		c, err := New(Options{
			Username: "user", Token: "token", BaseURL: srv.URL, GraphQLURL: srv.URL + "/graphql",
			ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
			HTTP: httpclient.New(opts), WebHTTP: httpclient.New(opts), Jar: jar, WebURL: srv.URL,
			Email: "hunter@example.com", Password: "hunter2", TOTPSecret: secret, Browser: host,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.browserLogin(context.Background()); err != nil {
			t.Fatalf("browserLogin failed: %v", err)
		}
		mu.Lock()
		ok := reachedHome
		mu.Unlock()
		if !ok {
			t.Fatal("browserLogin returned nil without reaching signed-in home page")
		}
	})

	t.Run("captures top-level role=alert outside form", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><html><body>
				<div role="alert">Verify your device before continuing</div>
				<form><input id="sign_in_email"><input id="sign_in_password" type="password"><button type="submit">Sign in</button></form>
			</body></html>`))
		}))
		defer srv.Close()
		jar, _ := cookiejar.New(nil)
		opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }, Jar: jar}
		host := weblogin.NewHost(weblogin.Chrome{Headless: true})
		defer func() { _ = host.Close() }()
		c, err := New(Options{
			Username: "user", Token: "token", BaseURL: srv.URL, GraphQLURL: srv.URL + "/graphql",
			ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
			HTTP: httpclient.New(opts), WebHTTP: httpclient.New(opts), Jar: jar, WebURL: srv.URL,
			Email: "hunter@example.com", Password: "hunter2", TOTPSecret: secret, Browser: host,
		})
		if err != nil {
			t.Fatal(err)
		}
		err = c.browserLogin(context.Background())
		if err == nil || !strings.Contains(err.Error(), "Verify your device before continuing") {
			t.Fatalf("err = %v, want top-level role=alert text", err)
		}
	})

	run2FACase := func(t *testing.T, name string, handler func(reachedHome *bool, mu *sync.Mutex) http.Handler) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			var reachedHome bool
			srv := httptest.NewServer(handler(&reachedHome, &mu))
			defer srv.Close()

			jar, _ := cookiejar.New(nil)
			opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }, Jar: jar}
			host := weblogin.NewHost(weblogin.Chrome{Headless: true})
			defer func() { _ = host.Close() }()
			c, err := New(Options{
				Username: "user", Token: "token", BaseURL: srv.URL, GraphQLURL: srv.URL + "/graphql",
				ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
				HTTP: httpclient.New(opts), WebHTTP: httpclient.New(opts), Jar: jar, WebURL: srv.URL,
				Email: "hunter@example.com", Password: "hunter2", TOTPSecret: secret, Browser: host,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.browserLogin(context.Background()); err != nil {
				t.Fatalf("browserLogin failed: %v", err)
			}
			mu.Lock()
			ok := reachedHome
			mu.Unlock()
			if !ok {
				t.Fatal("browserLogin returned nil without reaching signed-in home page")
			}
		})
	}

	validTOTP := func(got string) bool {
		now, before := time.Now(), time.Now().Add(-totp.Period)
		cur, _ := totp.Code(secret, now)
		prev, _ := totp.Code(secret, before)
		return got == cur || got == prev
	}

	run2FACase(t, "authenticator code beside security key alternative", func(reachedHome *bool, mu *sync.Mutex) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == csrfPage:
				mu.Lock()
				*reachedHome = true
				mu.Unlock()
				_, _ = w.Write([]byte(`<meta name="csrf-token" content="tok-1">Signed in`))
			case r.Method == http.MethodPost:
				if !validTOTP(r.PostFormValue("challenge")) {
					http.Error(w, "invalid app code", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, csrfPage, http.StatusSeeOther)
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><title>Two-factor authentication | HackerOne</title>
					<h1>Two-factor authentication</h1><form method="post" action="/users/sign_in">
					<strong>Authenticator code</strong><label>Use your authenticator app
					<input type="password" name="challenge" maxlength="6"></label>
					<button type="submit">Verify</button><a href="/backup">Use a backup code</a>
					<button type="button">Use security key</button></form>`))
			}
		})
	})

	run2FACase(t, "handles renamed otp_attempt input on 2FA page", func(reachedHome *bool, mu *sync.Mutex) http.Handler {
		var authed atomic.Bool
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in" && r.Form.Has("user[otp_attempt]"):
				if !validTOTP(r.Form.Get("user[otp_attempt]")) {
					http.Error(w, "bad code", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, csrfPage, http.StatusSeeOther)
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in":
				if r.Form.Get("email") != "hunter@example.com" || r.Form.Get("password") != "hunter2" {
					http.Error(w, "missing credentials", http.StatusBadRequest)
					return
				}
				authed.Store(true)
				http.Redirect(w, r, "/users/sign_in", http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in" && authed.Load():
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Two-factor authentication | HackerOne</title></head><body>
					<form method="post" action="/users/sign_in">
						<input id="user_otp_attempt" name="user[otp_attempt]" type="text" autocomplete="one-time-code">
						<button type="submit">Verify</button>
					</form>
				</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form method="post" action="/users/sign_in">
						<input id="sign_in_email" name="email" type="email">
						<input id="sign_in_password" name="password" type="password">
						<button type="submit">Sign in</button>
					</form>
				</body></html>`))
			case r.URL.Path == csrfPage:
				mu.Lock()
				*reachedHome = true
				mu.Unlock()
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-1"></head><body>Signed in</body></html>`))
			default:
				http.NotFound(w, r)
			}
		})
	})

	run2FACase(t, "handles split 6-digit OTP inputs on 2FA page", func(reachedHome *bool, mu *sync.Mutex) http.Handler {
		var authed atomic.Bool
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in" && r.Form.Has("otp"):
				if !validTOTP(r.Form.Get("otp")) {
					http.Error(w, "bad code", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, csrfPage, http.StatusSeeOther)
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in":
				authed.Store(true)
				http.Redirect(w, r, "/users/sign_in", http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in" && authed.Load():
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Two-factor authentication | HackerOne</title></head><body>
					<form id="split-form" method="post" action="/users/sign_in">
						<input type="text" maxlength="1" inputmode="numeric" class="otp-box">
						<input type="text" maxlength="1" inputmode="numeric" class="otp-box">
						<input type="text" maxlength="1" inputmode="numeric" class="otp-box">
						<input type="text" maxlength="1" inputmode="numeric" class="otp-box">
						<input type="text" maxlength="1" inputmode="numeric" class="otp-box">
						<input type="text" maxlength="1" inputmode="numeric" class="otp-box">
						<input type="hidden" name="otp" id="otp-full">
						<button type="button" id="verify-btn">Verify</button>
					</form>
					<script>
						document.getElementById('verify-btn').addEventListener('click', function() {
							document.getElementById('otp-full').value = [...document.querySelectorAll('.otp-box')].map(e => e.value).join('');
							document.getElementById('split-form').submit();
						});
					</script>
				</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form method="post" action="/users/sign_in">
						<input id="sign_in_email" name="email" type="email">
						<input id="sign_in_password" name="password" type="password">
						<button type="submit">Sign in</button>
					</form>
				</body></html>`))
			case r.URL.Path == csrfPage:
				mu.Lock()
				*reachedHome = true
				mu.Unlock()
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-1"></head><body>Signed in</body></html>`))
			default:
				http.NotFound(w, r)
			}
		})
	})

	run2FACase(t, "switches from passkey/alternative 2FA view to authenticator input", func(reachedHome *bool, mu *sync.Mutex) http.Handler {
		var authed atomic.Bool
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in" && r.Form.Has("code"):
				if !validTOTP(r.Form.Get("code")) {
					http.Error(w, "bad code", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, csrfPage, http.StatusSeeOther)
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in":
				authed.Store(true)
				http.Redirect(w, r, "/users/sign_in", http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in" && authed.Load():
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Two-factor authentication | HackerOne</title></head><body>
					<div id="passkey-view">
						<h2>Use your security key</h2>
						<button type="button" id="try-other">Try another way</button>
					</div>
					<div id="method-picker" style="display:none">
						<button type="button" id="pick-totp">Use authenticator app</button>
					</div>
					<form id="totp-form" method="post" action="/users/sign_in" style="display:none">
						<input id="otp-input" name="code" type="text" autocomplete="one-time-code">
						<button type="submit">Verify</button>
					</form>
					<script>
						document.getElementById('try-other').addEventListener('click', function() {
							document.getElementById('passkey-view').style.display = 'none';
							document.getElementById('method-picker').style.display = 'block';
						});
						document.getElementById('pick-totp').addEventListener('click', function() {
							document.getElementById('method-picker').style.display = 'none';
							document.getElementById('totp-form').style.display = 'block';
						});
					</script>
				</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form method="post" action="/users/sign_in">
						<input id="sign_in_email" name="email" type="email">
						<input id="sign_in_password" name="password" type="password">
						<button type="submit">Sign in</button>
					</form>
				</body></html>`))
			case r.URL.Path == csrfPage:
				mu.Lock()
				*reachedHome = true
				mu.Unlock()
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-1"></head><body>Signed in</body></html>`))
			default:
				http.NotFound(w, r)
			}
		})
	})

	run2FACase(t, "handles shadow DOM 2FA switch link and TOTP input", func(reachedHome *bool, mu *sync.Mutex) http.Handler {
		var authed atomic.Bool
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in" && r.Form.Has("code"):
				if !validTOTP(r.Form.Get("code")) {
					http.Error(w, "bad code", http.StatusBadRequest)
					return
				}
				http.Redirect(w, r, csrfPage, http.StatusSeeOther)
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in":
				authed.Store(true)
				http.Redirect(w, r, "/users/sign_in", http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in" && authed.Load():
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Two-factor authentication | HackerOne</title></head><body>
					<h1-auth-card></h1-auth-card>
					<script>
						class H1AuthCard extends HTMLElement {
							constructor() {
								super();
								const root = this.attachShadow({ mode: 'open' });
								root.innerHTML = ` + "`" + `
									<div id="webauthn">
										<h2>Use security key</h2>
										<a href="#other" id="other-link">Other options</a>
									</div>
									<form id="totp-form" method="post" action="/users/sign_in" style="display:none">
										<input id="shadow-otp" name="code" type="text" autocomplete="one-time-code">
										<button type="submit">Verify</button>
									</form>
								` + "`" + `;
								root.getElementById('other-link').addEventListener('click', (e) => {
									e.preventDefault();
									root.getElementById('webauthn').style.display = 'none';
									root.getElementById('totp-form').style.display = 'block';
								});
							}
						}
						customElements.define('h1-auth-card', H1AuthCard);
					</script>
				</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form method="post" action="/users/sign_in">
						<input id="sign_in_email" name="email" type="email">
						<input id="sign_in_password" name="password" type="password">
						<button type="submit">Sign in</button>
					</form>
				</body></html>`))
			case r.URL.Path == csrfPage:
				mu.Lock()
				*reachedHome = true
				mu.Unlock()
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="tok-1"></head><body>Signed in</body></html>`))
			default:
				http.NotFound(w, r)
			}
		})
	})

	t.Run("rejects security key only 2FA prompt immediately", func(t *testing.T) {
		var authed atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/users/sign_in":
				authed.Store(true)
				http.Redirect(w, r, "/users/sign_in", http.StatusSeeOther)
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in" && authed.Load():
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><head><title>Two-factor authentication | HackerOne</title></head><body>
					<h1-webauthn></h1-webauthn>
					<script>
						class H1WebAuthn extends HTMLElement {
							constructor() {
								super();
								const root = this.attachShadow({ mode: 'open' });
								root.innerHTML = '<h2>Two-factor authentication</h2><button type="button">Use security key</button>';
							}
						}
						customElements.define('h1-webauthn', H1WebAuthn);
					</script>
				</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/users/sign_in":
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<!doctype html><html><body>
					<form method="post" action="/users/sign_in">
						<input id="sign_in_email" name="email" type="email">
						<input id="sign_in_password" name="password" type="password">
						<button type="submit">Sign in</button>
					</form>
				</body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		jar, _ := cookiejar.New(nil)
		opts := httpclient.Options{RatePerSecond: 1000, Burst: 100, MaxAttempts: 1, Sleep: func(context.Context, time.Duration) error { return nil }, Jar: jar}
		host := weblogin.NewHost(weblogin.Chrome{Headless: true})
		defer func() { _ = host.Close() }()
		c, err := New(Options{
			Username: "user", Token: "token", BaseURL: srv.URL, GraphQLURL: srv.URL + "/graphql",
			ScopesPerMinute: 1e6, StatsPerSecond: 1e6,
			HTTP: httpclient.New(opts), WebHTTP: httpclient.New(opts), Jar: jar, WebURL: srv.URL,
			Email: "hunter@example.com", Password: "hunter2", TOTPSecret: secret, Browser: host,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		err = c.browserLogin(ctx)
		if err == nil || !weblogin.IsRejection(err) || !strings.Contains(err.Error(), "security key (WebAuthn)") {
			t.Fatalf("err = %v, want Rejection mentioning security key (WebAuthn)", err)
		}
	})
}
