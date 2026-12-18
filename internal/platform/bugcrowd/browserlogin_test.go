package bugcrowd

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// oktaSite is Bugcrowd's sign-in as Chrome meets it, on one server: the
// site on 127.0.0.1, Okta on localhost. Okta asks for a passkey first
// (failing, as it does in a browser that has none), then offers the
// methods to pick from as its classic widget lays them out.
func oktaSite(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	page := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><title>Sign In</title><body><div class="okta-sign-in">%s</div></body>`, body)
	}
	row := func(name, key, href string) string {
		return `<div class="authenticator-row clearfix"><div class="authenticator-description"><h3 class="authenticator-label">` + name +
			`</h3></div><div class="authenticator-button" data-se="` + key + `"><a class="button select-factor link-button" data-se="button" href="` + href + `">Select</a></div></div>`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		host, port, _ := net.SplitHostPort(r.Host)
		if r.URL.Path != "/favicon.ico" {
			mu.Lock()
			seen = append(seen, host+r.URL.Path)
			mu.Unlock()
		}
		okta := "http://localhost:" + port
		switch {
		case host == "127.0.0.1" && r.URL.Path == "/user/sign_in":
			http.Redirect(w, r, okta+"/signin", http.StatusFound)
		case host == "127.0.0.1":
			page(w, `<h1>Dashboard</h1>`)
		case r.URL.Path == "/signin":
			page(w, `<form method="post" action="/password"><input name="identifier"><input type="checkbox" name="rememberMe"></form>`)
		case r.URL.Path == "/password":
			page(w, `<form method="post" action="/passkey"><input type="password" name="credentials.passcode"></form>`)
		case r.URL.Path == "/passkey":
			if r.Method == http.MethodPost && r.Form.Get("credentials.passcode") != testPassword {
				page(w, `<div class="o-form-error-container"><div role="alert">Password is incorrect</div></div><form><input type="password" name="credentials.passcode"></form>`)
				return
			}
			page(w, `<h2>Verify with Security Key or Biometric Authenticator</h2>
				<div class="o-form-error-container"><div class="okta-form-infobox-error" role="alert">The operation either timed out or was not allowed.</div></div>
				<button>Retry</button><a href="/cant">Can't verify?</a>
				<a class="link js-switchAuthenticator" data-se="switchAuthenticator" href="/choose">Verify with something else</a>`)
		case r.URL.Path == "/choose":
			page(w, `<h2>Verify it's you with a security method</h2><div class="authenticator-list">`+
				row("Security Key or Biometric Authenticator", "webauthn", "/passkey")+row("Bugcrowd Legacy OTP", "custom_otp", "/code")+`</div>`)
		case r.URL.Path == "/code":
			page(w, `<form method="post" action="/done"><input name="credentials.passcode"></form>`)
		case r.URL.Path == "/done":
			now := time.Now()
			cur, _ := totp.Code(testSecret, now)
			prev, _ := totp.Code(testSecret, now.Add(-totp.Period))
			if c := r.Form.Get("credentials.passcode"); c != cur && c != prev {
				page(w, `<div class="o-form-error-container"><div role="alert">Invalid code</div></div><form><input name="credentials.passcode"></form>`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "_bugcrowd_session", Value: "s1", Path: "/"})
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// Okta asking for a passkey first: the login verifies with something
// else, picks the authenticator app (Bugcrowd Legacy OTP) and types its
// code.
func TestBrowserLoginSwitchesFromPasskey(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}
	srv, seen := oktaSite(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	host := weblogin.NewHost(weblogin.Chrome{Headless: true})
	defer func() { _ = host.Close() }()
	jar, _ := cookiejar.New(nil)
	c, err := New(Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret, Browser: host, Jar: jar,
		LoginState: filepath.Join(t.TempDir(), "login.json"), BaseURL: "http://127.0.0.1:" + port,
		IdentityURL: "http://127.0.0.1:" + port, OktaURL: "http://localhost:" + port})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.browserLogin(context.Background()); err != nil {
		t.Fatalf("%v (pages %v)", err, *seen)
	}
	path := strings.Join(*seen, " ")
	if !strings.Contains(path, "localhost/passkey localhost/choose localhost/code localhost/done") {
		t.Errorf("pages %s, want the passkey page, then the choice, the app's code and in", path)
	}
}

// Clicking "Keep me signed in" moves focus onto the checkbox where Enter does
// not submit; clickBugcrowdSubmit clicks the submit button and finishes login.
func TestBrowserLoginClicksSubmitAfterKeepMeSignedIn(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}
	var mu sync.Mutex
	var gotKeepSignedIn string
	var reachedDashboard bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		host, port, _ := net.SplitHostPort(r.Host)
		okta := "http://localhost:" + port
		page := func(body string) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>Bugcrowd - Sign In</title><body><div class="okta-sign-in">%s</div></body>`, body)
		}
		switch {
		case host == "127.0.0.1" && r.URL.Path == "/user/sign_in":
			http.Redirect(w, r, okta+"/oauth2/default/v1/authorize", http.StatusFound)
		case host == "127.0.0.1" && r.URL.Path == "/dashboard":
			mu.Lock()
			reachedDashboard = true
			mu.Unlock()
			page(`<h1>Dashboard</h1>`)
		case r.URL.Path == "/oauth2/default/v1/authorize":
			page(`<form method="post" action="/password">
				<input name="identifier">
				<input type="checkbox" name="rememberMe">
				<input type="submit" value="Next">
			</form>`)
		case r.URL.Path == "/password":
			if r.Method == http.MethodPost && r.Form.Get("identifier") != testEmail {
				http.Error(w, "missing email", http.StatusBadRequest)
				return
			}
			page(`<form id="pw-form" method="post" action="/done">
				<input type="password" name="credentials.passcode">
				<label><input type="checkbox" id="keep-signed-in" name="keepSignedIn"> Keep me signed in</label>
				<button type="submit" id="pw-submit">Verify</button>
			</form>
			<script>
				document.getElementById('keep-signed-in').addEventListener('click', function() { this.focus(); });
				document.getElementById('pw-form').addEventListener('keydown', function(e) {
					if (e.key === 'Enter' && e.target.type === 'checkbox') e.preventDefault();
				});
			</script>`)
		case r.URL.Path == "/done":
			if r.Form.Get("credentials.passcode") != testPassword {
				http.Error(w, "bad password", http.StatusBadRequest)
				return
			}
			mu.Lock()
			gotKeepSignedIn = r.Form.Get("keepSignedIn")
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "_bugcrowd_session", Value: "s1", Path: "/"})
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	host := weblogin.NewHost(weblogin.Chrome{Headless: true})
	defer func() { _ = host.Close() }()
	jar, _ := cookiejar.New(nil)
	c, err := New(Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret, Browser: host, Jar: jar,
		LoginState: filepath.Join(t.TempDir(), "login.json"), BaseURL: "http://127.0.0.1:" + port,
		IdentityURL: "http://127.0.0.1:" + port, OktaURL: "http://localhost:" + port})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.browserLogin(ctx); err != nil {
		t.Fatalf("browserLogin failed: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reachedDashboard {
		t.Fatal("did not reach /dashboard")
	}
	if gotKeepSignedIn != "on" {
		t.Errorf("keepSignedIn = %q, want %q", gotKeepSignedIn, "on")
	}
}

// Okta Identity Engine flows that render only "Can't verify?" + "Back to sign in"
// after password click "Can't verify?" to reveal the authenticator chooser.
func TestBrowserLoginClicksCantVerifyToChooseTOTP(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}
	var mu sync.Mutex
	var seen []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		host, port, _ := net.SplitHostPort(r.Host)
		if r.URL.Path != "/favicon.ico" {
			mu.Lock()
			seen = append(seen, host+r.URL.Path)
			mu.Unlock()
		}
		okta := "http://localhost:" + port
		page := func(body string) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>Bugcrowd - Sign In</title><body><div class="okta-sign-in">%s</div></body>`, body)
		}
		switch {
		case host == "127.0.0.1" && r.URL.Path == "/user/sign_in":
			http.Redirect(w, r, okta+"/oauth2/default/v1/authorize", http.StatusFound)
		case host == "127.0.0.1":
			page(`<h1>Dashboard</h1>`)
		case r.URL.Path == "/oauth2/default/v1/authorize":
			page(`<form method="post" action="/password"><input name="identifier"><button type="submit">Next</button></form>`)
		case r.URL.Path == "/password":
			page(`<form method="post" action="/oie-challenge"><input type="password" name="credentials.passcode"><button type="submit">Verify</button></form>`)
		case r.URL.Path == "/oie-challenge":
			page(`<h2>Verify with Okta FastPass</h2>
				<button type="button">Can't verify?</button>
				<a href="/signin">Back to sign in</a>`)
		case r.URL.Path == "/choose":
			page(`<div data-se="authenticator-row"><span>Google Authenticator</span><a href="/code">Select</a></div>`)
		case r.URL.Path == "/code":
			page(`<form method="post" action="/done"><input name="credentials.passcode"><button type="submit">Verify</button></form>`)
		case r.URL.Path == "/done":
			now := time.Now()
			cur, _ := totp.Code(testSecret, now)
			prev, _ := totp.Code(testSecret, now.Add(-totp.Period))
			if code := r.Form.Get("credentials.passcode"); code != cur && code != prev {
				page(`<div class="o-form-error-container"><div role="alert">Invalid code</div></div><form><input name="credentials.passcode"></form>`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "_bugcrowd_session", Value: "s1", Path: "/"})
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
		}
	}))
	// Patch /oie-challenge so clicking "Can't verify?" reveals the chooser inline.
	origHandler := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "127.0.0.1") && r.URL.Path == "/oie-challenge" {
			mu.Lock()
			seen = append(seen, "localhost"+r.URL.Path)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><title>Bugcrowd - Sign In</title><body><div class="okta-sign-in">
				<h2>Verify with Okta FastPass</h2>
				<div id="more" style="display:none"><a href="/choose">Verify with something else</a></div>
				<button type="button" onclick="document.getElementById('more').style.display='block'">Can't verify?</button>
				<a href="/oauth2/default/v1/authorize">Back to sign in</a>
			</div></body>`)
			return
		}
		origHandler.ServeHTTP(w, r)
	})
	defer srv.Close()

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	host := weblogin.NewHost(weblogin.Chrome{Headless: true})
	defer func() { _ = host.Close() }()
	jar, _ := cookiejar.New(nil)
	c, err := New(Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret, Browser: host, Jar: jar,
		LoginState: filepath.Join(t.TempDir(), "login.json"), BaseURL: "http://127.0.0.1:" + port,
		IdentityURL: "http://127.0.0.1:" + port, OktaURL: "http://localhost:" + port})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.browserLogin(context.Background()); err != nil {
		mu.Lock()
		got := strings.Join(seen, " ")
		mu.Unlock()
		t.Fatalf("%v (pages %s)", err, got)
	}
	mu.Lock()
	path := strings.Join(seen, " ")
	mu.Unlock()
	if !strings.Contains(path, "localhost/oie-challenge localhost/choose localhost/code localhost/done") {
		t.Errorf("pages = %s, want oie-challenge -> choose -> code -> done", path)
	}
}

// When Okta's SPA calls navigator.credentials.get({publicKey}) after password
// submit, rejectBugcrowdWebAuthnJS rejects immediately so "Verify with something
// else" appears and completes TOTP login; if Okta offers no authenticator-app
// fallback after "Can't verify?", browserLogin returns a fast Rejection instead
// of hanging for StepWait.
func TestBrowserLoginWebAuthnRejectAndFastRejection(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}

	t.Run("SPA WebAuthn immediate reject reveals switch", func(t *testing.T) {
		var mu sync.Mutex
		var seen []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			host, port, _ := net.SplitHostPort(r.Host)
			if r.URL.Path != "/favicon.ico" {
				mu.Lock()
				seen = append(seen, host+r.URL.Path)
				mu.Unlock()
			}
			okta := "http://localhost:" + port
			page := func(body string) {
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprintf(w, `<!doctype html><title>Bugcrowd - Sign In</title><body><div class="okta-sign-in">%s</div></body>`, body)
			}
			switch {
			case host == "127.0.0.1" && r.URL.Path == "/user/sign_in":
				http.Redirect(w, r, okta+"/oauth2/default/v1/authorize", http.StatusFound)
			case host == "127.0.0.1":
				page(`<h1>Dashboard</h1>`)
			case r.URL.Path == "/oauth2/default/v1/authorize":
				page(`<form id="pw" onsubmit="event.preventDefault(); document.getElementById('pw').style.display='none'; document.getElementById('wa').style.display='block'; navigator.credentials.get({publicKey:{challenge:new Uint8Array(8)}}).catch(()=>{document.getElementById('sw').style.display='inline';});">
					<input type="password" name="credentials.passcode"><button type="submit">Verify</button></form>
					<div id="wa" style="display:none"><h2>Verify with Security Key or Biometric Authenticator</h2><a id="sw" href="/choose" style="display:none">Verify with something else</a></div>`)
			case r.URL.Path == "/choose":
				page(`<div data-se="authenticator-row"><span>Google Authenticator</span><a href="/code">Select</a></div>`)
			case r.URL.Path == "/code":
				page(`<form method="post" action="/done"><input name="credentials.passcode"><button type="submit">Verify</button></form>`)
			case r.URL.Path == "/done":
				now := time.Now()
				cur, _ := totp.Code(testSecret, now)
				prev, _ := totp.Code(testSecret, now.Add(-totp.Period))
				if code := r.Form.Get("credentials.passcode"); code != cur && code != prev {
					page(`<div class="o-form-error-container"><div role="alert">Invalid code</div></div>`)
					return
				}
				http.SetCookie(w, &http.Cookie{Name: "_bugcrowd_session", Value: "s1", Path: "/"})
				http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
			}
		}))
		defer srv.Close()

		_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
		host := weblogin.NewHost(weblogin.Chrome{Headless: true})
		defer func() { _ = host.Close() }()
		jar, _ := cookiejar.New(nil)
		c, err := New(Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret, Browser: host, Jar: jar,
			LoginState: filepath.Join(t.TempDir(), "login.json"), BaseURL: "http://127.0.0.1:" + port,
			IdentityURL: "http://127.0.0.1:" + port, OktaURL: "http://localhost:" + port})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.browserLogin(context.Background()); err != nil {
			t.Fatalf("browserLogin failed: %v", err)
		}
		mu.Lock()
		path := strings.Join(seen, " ")
		mu.Unlock()
		if !strings.Contains(path, "localhost/choose localhost/code localhost/done") {
			t.Errorf("pages = %s, want choose -> code -> done", path)
		}
	})

	t.Run("Security key without fallback rejects quickly", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, port, _ := net.SplitHostPort(r.Host)
			okta := "http://localhost:" + port
			if host == "127.0.0.1" && r.URL.Path == "/user/sign_in" {
				http.Redirect(w, r, okta+"/oauth2/default/v1/authorize", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><title>Bugcrowd - Sign In</title><body><div class="okta-sign-in">
				<h2>Verify with Security Key or Biometric Authenticator</h2>
				<button type="button">Can't verify?</button>
				<a href="/signin">Back to sign in</a>
			</div></body>`)
		}))
		defer srv.Close()

		_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
		host := weblogin.NewHost(weblogin.Chrome{Headless: true})
		defer func() { _ = host.Close() }()
		jar, _ := cookiejar.New(nil)
		c, err := New(Options{Email: testEmail, Password: testPassword, TOTPSecret: testSecret, Browser: host, Jar: jar,
			LoginState: filepath.Join(t.TempDir(), "login.json"), BaseURL: "http://127.0.0.1:" + port,
			IdentityURL: "http://127.0.0.1:" + port, OktaURL: "http://localhost:" + port})
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		err = c.browserLogin(context.Background())
		if !weblogin.IsRejection(err) || !strings.Contains(err.Error(), "Security Key") {
			t.Fatalf("err = %v, want fast Rejection mentioning Security Key", err)
		}
		if elapsed := time.Since(start); elapsed > 20*time.Second {
			t.Errorf("took %s, want fast rejection < 20s", elapsed)
		}
	})
}
