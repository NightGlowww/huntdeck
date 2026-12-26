package bugcrowd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// Model the Okta widget switching methods without leaving the page. An old
// passcode input can still be in the DOM when the new challenge is shown.
func TestBrowserLoginPrefersGoogleOTP(t *testing.T) {
	if _, err := browser.Find(""); err != nil {
		t.Skip("no Chrome:", err)
	}
	var accepted, other atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, _ := net.SplitHostPort(r.Host)
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/user/sign_in":
			http.Redirect(w, r, "http://localhost:"+port+"/passkey", http.StatusFound)
		case "/passkey":
			fmt.Fprint(w, `<!doctype html><body>
				<section id="key">
					<h2>Verify with Security Key or Biometric Authenticator</h2>
					<a href="/wrong">Can't verify?</a>
					<a href="#" onclick="key.hidden=true; choices.hidden=false; return false">Verify with something else</a>
					<a href="/wrong">Back to sign in</a>
				</section>
				<section hidden id="choices">
					<h2>Verify it's you with a security method</h2>
					<div class="authenticator-row">Security Key or Biometric Authenticator <a href="/wrong">Select</a></div>
					<div class="authenticator-row">Bugcrowd Legacy OTP <a href="/wrong">Select</a></div>
					<div class="authenticator-row"><h3>Google Authenticator</h3>
						<div data-se="google_otp" style="display:inline-block;position:relative"><a href="#" onclick="choices.hidden=true; google.hidden=false; return false">Select</a>
							<span style="position:absolute;inset:0" aria-hidden="true"></span></div>
					</div>
				</section>
				<input name="credentials.passcode" type="password" hidden>
				<form hidden id="google" action="/verify" method="post">
					<h2>Verify with Google Authenticator</h2>
					<label>Enter code<input name="credentials.passcode" type="password" autocomplete="one-time-code"></label>
					<button type="submit">Verify</button>
					<a href="/wrong">Verify with something else</a>
				</form>`)
		case "/verify":
			want, _ := totp.Code(testSecret, testNow)
			if host == "localhost" && r.Method == http.MethodPost && r.PostFormValue("credentials.passcode") == want {
				accepted.Add(1)
			} else {
				other.Add(1)
			}
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
		case "/wrong":
			other.Add(1)
			http.Redirect(w, r, "http://127.0.0.1:"+port+"/dashboard", http.StatusFound)
		case "/dashboard":
			fmt.Fprint(w, "<h1>Dashboard</h1>")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := weblogin.NewHost(weblogin.Chrome{Headless: true})
	defer func() { _ = host.Close() }()
	jar, _ := cookiejar.New(nil)
	var lookups int
	c, err := New(Options{Email: testEmail, Password: testPassword, LoginSources: weblogin.Sources{Code: func(context.Context, time.Time) (string, error) {
		lookups++
		return totp.Code(testSecret, testNow)
	}},
		Now: func() time.Time { return testNow }, Browser: host, Jar: jar, BaseURL: srv.URL,
		OktaURL: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := c.browserLogin(ctx); err != nil {
		t.Fatal(err)
	}
	if accepted.Load() != 1 || other.Load() != 0 || lookups != 1 {
		t.Fatalf("lookups = %d, Google Authenticator submissions = %d, wrong steps = %d", lookups, accepted.Load(), other.Load())
	}
}

func TestOTPProviderFreshness(t *testing.T) {
	now := testNow.Add(23 * time.Second)
	c := &weblogin.Account{Now: func() time.Time { return now }, Sleep: func(ctx context.Context, d time.Duration) error {
		now = now.Add(d)
		return ctx.Err()
	}}
	var calls int
	c.Sources.Code = func(context.Context, time.Time) (string, error) {
		calls++
		if totp.NextStep(now).Sub(now) < 8*time.Second {
			t.Fatal("asked for a code with too little time left to submit")
		}
		if calls == 1 {
			now = now.Add(totp.Period)
			return "999999", nil
		}
		return "012345", nil
	}
	if code, err := c.Code(t.Context()); err != nil || code != "012345" || calls != 2 {
		t.Fatal("the provider crossed a time boundary and the stale code was not discarded")
	}
	used := totp.Step(now)
	if _, err := c.Code(t.Context()); err != nil || totp.Step(now) <= used {
		t.Fatal("a second login must wait for the next step")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Code(ctx); !errors.Is(err, context.Canceled) || calls != 3 {
		t.Fatal("canceled login should not read a code")
	}
}

func TestIDXOTPProvider(t *testing.T) {
	for _, mode := range []string{"valid", "invalid", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f := newFake(t)
			var calls int
			c := f.client(t, Options{Email: testEmail, Password: testPassword, LoginSources: weblogin.Sources{Code: func(context.Context, time.Time) (string, error) {
				calls++
				switch mode {
				case "invalid":
					return "12345x", nil
				case "unavailable":
					return "", errors.New("private provider detail")
				}
				return totp.Code(testSecret, testNow)
			}}})
			err := c.KeepAlive(t.Context())
			if mode == "valid" {
				if err != nil || c.KeepAlive(t.Context()) != nil || calls != 1 {
					t.Fatal("only the first login should need a code")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "1Password") || strings.Contains(err.Error(), "private") || c.loginErr != nil || calls != 1 {
				t.Fatal("a provider failure should be redacted and should not stick as a password rejection")
			}
		})
	}
}

func TestIDXPrefersGoogleOTP(t *testing.T) {
	const selection = `{"name":"select-authenticator-authenticate","href":"/select","value":[{"name":"authenticator","options":[
		{"label":"Email","value":{"form":{"value":[{"name":"id","value":"mail"},{"name":"methodType","value":"otp"}]}},"relatesTo":"$.authenticatorEnrollments.value[0]"},
		{"label":"Bugcrowd Legacy OTP","value":{"form":{"value":[{"name":"id","value":"legacy"}]}},"relatesTo":"$.authenticatorEnrollments.value[1]"},
		{"value":{"form":{"value":[{"name":"id","value":"google"},{"name":"methodType","value":"otp"}]}},"relatesTo":"$.authenticatorEnrollments.value[2]"}
	]}]}`
	for _, challenge := range []bool{true, false} {
		extra := ""
		if challenge {
			extra = `{"name":"challenge-authenticator","href":"/answer"},`
		}
		var state idxResponse
		if err := json.Unmarshal([]byte(`{"stateHandle":"state","remediation":{"value":[`+extra+selection+`]},
			"currentAuthenticatorEnrollment":{"value":{"type":"security_key","key":"webauthn"}},
			"authenticatorEnrollments":{"value":[{"type":"email","key":"okta_email"},{"key":"custom_otp"},{"key":"google_otp"}]}}`), &state); err != nil {
			t.Fatal(err)
		}
		sent := true
		body, href, err := (&Client{account: &weblogin.Account{TOTPSecret: testSecret}}).answer(t.Context(), &state, &sent)
		choice, _ := body["authenticator"].(map[string]any)
		if err != nil || href != "/select" || choice["id"] != "google" || body["stateHandle"] != "state" || body["credentials"] != nil {
			t.Errorf("challenge=%t: expected only Google selection and state, got choice %v, err %v", challenge, choice["id"], err)
		}
	}
}
