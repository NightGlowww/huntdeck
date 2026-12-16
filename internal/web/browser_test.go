package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// fakeBrowser is the shared login browser, with a tab for "fake": Show
// opens it, and shown lists the tabs brought forward.
type fakeBrowser struct {
	running  bool
	shown    []string
	showErr  error
	closeErr error
}

func (b *fakeBrowser) Show(_ context.Context, tab string) error {
	if b.showErr != nil {
		return b.showErr
	}
	b.running = true
	b.shown = append(b.shown, tab)
	return nil
}

func (b *fakeBrowser) Tabs() []string { return []string{"fake"} }

func (b *fakeBrowser) Close() error {
	if b.closeErr != nil {
		return b.closeErr
	}
	b.running = false
	return nil
}

func (b *fakeBrowser) Running() bool { return b.running }

func TestBrowserTab(t *testing.T) {
	// Without a login browser there's no tab, and ?tab=browser shows Polling.
	plain := newTestEnv(t)
	_, body := plain.do(plain.client(), "GET", "/settings?tab=browser", nil, nil)
	if strings.Contains(body, `href="/settings?tab=browser"`) || !strings.Contains(body, `id="platforms"`) {
		t.Error("the Browser tab shows without a login browser")
	}

	b := &fakeBrowser{}
	e := newTestEnv(t, func(d *Deps) {
		d.Browser = b
		d.VNC = &VNC{Addr: "127.0.0.1:1", Dir: t.TempDir()}
	})
	c := e.client()
	_, body = e.do(c, "GET", "/settings?tab=browser", nil, nil)
	for _, want := range []string{`id="browser"`, `action="/settings/browser/show"`, `name="platform" value="fake"`,
		`data-browser-state`, `data-vnc-toggle`, `data-vnc-wrap hidden`, `data-vnc="/novnc/websockify"`,
		`data-status-url="/settings/browser/status"`, `data-msg-closed=`, `data-msg-failed=`,
		`data-vnc-retry`, `Watch screen`, `Hide screen`, "vncview.js", "Close browser"} {
		if !strings.Contains(body, want) {
			t.Errorf("Browser tab lacks %s", want)
		}
	}
	res, statusBody := e.do(c, "GET", "/settings/browser/status", nil, nil)
	var st browserReply
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(statusBody), &st) != nil || st.Running {
		t.Errorf("browser status before open = %d %q", res.StatusCode, statusBody)
	}
	if strings.Contains(body, "data-running") {
		t.Error("the screen says the browser is running before it is")
	}

	tests := []struct {
		name       string
		path       string
		form       url.Values
		json       bool
		showErr    error
		closeErr   error
		wantStatus int
		wantTo     string // the redirect, without a script
		wantErr    string // the reply's error, with one
		wantShown  int
	}{
		{"show, from a form", "/settings/browser/show", url.Values{"platform": {"fake"}}, false, nil, nil, http.StatusSeeOther, "/settings?tab=browser", "", 1},
		{"show, from the script", "/settings/browser/show", url.Values{"platform": {"fake"}}, true, nil, nil, http.StatusOK, "", "", 2},
		{"an unknown platform", "/settings/browser/show", url.Values{"platform": {"nope"}}, true, nil, nil, http.StatusNotFound, "", "doesn't log in with the browser", 2},
		{"Chrome won't start", "/settings/browser/show", url.Values{"platform": {"fake"}}, false, errors.New("no Chrome"), nil, http.StatusSeeOther, "/settings?tab=browser&err=browser-failed", "", 2},
		{"close during a login", "/settings/browser/close", url.Values{}, true, nil, weblogin.ErrLoginRunning, http.StatusConflict, "", "login is running", 2},
		{"close", "/settings/browser/close", url.Values{}, true, nil, nil, http.StatusOK, "", "", 2},
	}
	for _, tt := range tests {
		b.showErr, b.closeErr = tt.showErr, tt.closeErr
		var h http.Header
		if tt.json {
			h = http.Header{"Accept": {"application/json"}}
		}
		res, body := e.do(c, "POST", tt.path, tt.form, h)
		if res.StatusCode != tt.wantStatus || res.Header.Get("Location") != tt.wantTo {
			t.Errorf("%s: %d → %q, want %d → %q", tt.name, res.StatusCode, res.Header.Get("Location"), tt.wantStatus, tt.wantTo)
		}
		if tt.json {
			var reply browserReply
			if err := json.Unmarshal([]byte(body), &reply); err != nil || !strings.Contains(reply.Error, tt.wantErr) || (tt.wantErr == "") != (reply.Error == "") {
				t.Errorf("%s: reply %s, want error %q", tt.name, body, tt.wantErr)
			}
		}
		if len(b.shown) != tt.wantShown {
			t.Errorf("%s: shown %v", tt.name, b.shown)
		}
	}
	if b.shown[0] != "fake" || b.running {
		t.Errorf("shown %v, running %v; want fake's tab, then closed", b.shown, b.running)
	}

	// A GET can't open it: state changes are POSTs.
	if res, _ := e.do(c, "GET", "/settings/browser/show?platform=fake", nil, nil); res.StatusCode < 400 || len(b.shown) != 2 {
		t.Errorf("GET show: %d, shown %v; want it refused", res.StatusCode, b.shown)
	}

	// Without VNC, live view is absent and the note explains why.
	withoutVNC := newTestEnv(t, func(d *Deps) { d.Browser = &fakeBrowser{} })
	_, noVNCBody := withoutVNC.do(withoutVNC.client(), "GET", "/settings?tab=browser", nil, nil)
	if strings.Contains(noVNCBody, `data-vnc`) || !strings.Contains(noVNCBody, `Live browser viewing is unavailable.`) {
		t.Errorf("expected non-live note without VNC")
	}
	// Read-only copies never expose browser status.
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true; d.Browser = &fakeBrowser{} })
	res, _ = ro.do(ro.client(), "GET", "/settings/browser/status", nil, nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("readOnly /settings/browser/status = %d, want 404", res.StatusCode)
	}
}

func TestBrowserSignInTrigger(t *testing.T) {
	started := make(chan string, 1)
	release := make(chan struct{})
	b := &fakeBrowser{}
	e := newTestEnv(t, func(d *Deps) {
		d.Browser = b
		d.VNC = &VNC{Addr: "127.0.0.1:1", Dir: t.TempDir()}
		d.SignIn = func(_ context.Context, platform string) error {
			started <- platform
			<-release
			return nil
		}
	})
	c := e.client()

	_, body := e.do(c, "GET", "/settings?tab=browser", nil, nil)
	if !strings.Contains(body, `action="/settings/browser/signin"`) || !strings.Contains(body, `Sign in now`) {
		t.Fatal("Browser tab missing immediate sign-in button")
	}

	// GET is refused: state changes are POSTs.
	if res, _ := e.do(c, "GET", "/settings/browser/signin?platform=fake", nil, nil); res.StatusCode < 400 {
		t.Errorf("GET signin status = %d, want 4xx", res.StatusCode)
	}

	// Unknown platform is 404.
	if res, _ := e.do(c, "POST", "/settings/browser/signin", url.Values{"platform": {"nope"}}, http.Header{"Accept": {"application/json"}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown platform status = %d, want 404", res.StatusCode)
	}

	// JSON POST triggers background sign-in and returns 202.
	res, jbody := e.do(c, "POST", "/settings/browser/signin", url.Values{"platform": {"fake"}}, http.Header{"Accept": {"application/json"}})
	var reply browserReply
	if res.StatusCode != http.StatusAccepted || json.Unmarshal([]byte(jbody), &reply) != nil || !reply.Started || reply.Message == "" {
		t.Fatalf("POST signin JSON = %d %q, want 202 started", res.StatusCode, jbody)
	}
	if got := <-started; got != "fake" {
		t.Fatalf("SignIn called with %q, want fake", got)
	}

	// Browser status reports active signing_in platforms while running.
	res, stBody := e.do(c, "GET", "/settings/browser/status", nil, nil)
	var stReply browserReply
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(stBody), &stReply) != nil || len(stReply.SigningIn) != 1 || stReply.SigningIn[0] != "fake" {
		t.Fatalf("GET status while signing in = %d %q, want signing_in=[fake]", res.StatusCode, stBody)
	}

	// Concurrent sign-in for same platform returns 409 Conflict.
	res, busyBody := e.do(c, "POST", "/settings/browser/signin", url.Values{"platform": {"fake"}}, http.Header{"Accept": {"application/json"}})
	if res.StatusCode != http.StatusConflict || !strings.Contains(busyBody, "already running") {
		t.Errorf("busy signin = %d %q, want 409 already running", res.StatusCode, busyBody)
	}
	close(release)

	// Return target honors /settings?tab=accounts for no-JS form fallback.
	if got := browserReturnTarget("/settings?tab=accounts"); got != "/settings?tab=accounts" {
		t.Errorf("browserReturnTarget accounts = %q, want /settings?tab=accounts", got)
	}

	// Without SignIn wired, returns form redirect with unavailable error.
	noSignIn := newTestEnv(t, func(d *Deps) { d.Browser = &fakeBrowser{} })
	res, _ = noSignIn.do(noSignIn.client(), "POST", "/settings/browser/signin", url.Values{"platform": {"fake"}, "return": {"/settings"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?err=browser-signin-unavailable" {
		t.Errorf("missing SignIn redirect = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}

	// Read-only refuses immediate sign-in.
	ro := newTestEnv(t, func(d *Deps) {
		d.ReadOnly = true
		d.Browser = b
		d.SignIn = func(context.Context, string) error { return nil }
	})
	if res, _ := ro.do(ro.client(), "POST", "/settings/browser/signin", url.Values{"platform": {"fake"}}, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("read-only signin = %d, want 403", res.StatusCode)
	}
}

type fakeClipboardBrowser struct {
	fakeBrowser
	tabs    []string
	pasted  []string
	sel     string
	copyErr error
	pastErr error
}

func (b *fakeClipboardBrowser) Tabs() []string {
	if len(b.tabs) > 0 {
		return b.tabs
	}
	return b.fakeBrowser.Tabs()
}

func (b *fakeClipboardBrowser) PasteText(_ context.Context, text string) error {
	if b.pastErr != nil {
		return b.pastErr
	}
	b.pasted = append(b.pasted, text)
	return nil
}

func (b *fakeClipboardBrowser) CopySelection(_ context.Context) (string, error) {
	if b.copyErr != nil {
		return "", b.copyErr
	}
	return b.sel, nil
}

func doJSON(t *testing.T, c *http.Client, method, fullURL, payload string) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if payload != "" {
		body = strings.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, fullURL, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	if payload != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

func TestBrowserClipboard(t *testing.T) {
	// ReadOnly hides /settings/browser/clipboard with 404.
	ro := newTestEnv(t, func(d *Deps) {
		d.ReadOnly = true
		d.Browser = &fakeClipboardBrowser{fakeBrowser: fakeBrowser{running: true}}
	})
	if res, _ := ro.do(ro.client(), http.MethodGet, "/settings/browser/clipboard", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only GET clipboard = %d, want 404", res.StatusCode)
	}
	if res, _ := doJSON(t, ro.client(), http.MethodPost, ro.srv.URL+"/settings/browser/clipboard", `{"text":"hi"}`); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only POST clipboard = %d, want 404", res.StatusCode)
	}

	// Browser without ClipboardBrowser returns 404.
	noClip := newTestEnv(t, func(d *Deps) { d.Browser = &fakeBrowser{running: true} })
	if res, _ := noClip.do(noClip.client(), http.MethodGet, "/settings/browser/clipboard", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("unsupported GET clipboard = %d, want 404", res.StatusCode)
	}

	// Stopped browser returns 409 Conflict.
	cb := &fakeClipboardBrowser{sel: "copied-from-page"}
	e := newTestEnv(t, func(d *Deps) { d.Browser = cb })
	c := e.client()
	if res, _ := e.do(c, http.MethodGet, "/settings/browser/clipboard", nil, nil); res.StatusCode != http.StatusConflict {
		t.Errorf("stopped GET clipboard = %d, want 409", res.StatusCode)
	}
	if res, _ := doJSON(t, c, http.MethodPost, e.srv.URL+"/settings/browser/clipboard", `{"text":"abc"}`); res.StatusCode != http.StatusConflict {
		t.Errorf("stopped POST clipboard = %d, want 409", res.StatusCode)
	}

	// Running browser supports GET and POST clipboard with no-store.
	cb.running = true
	res, body := doJSON(t, c, http.MethodPost, e.srv.URL+"/settings/browser/clipboard", `{"text":"123456"}`)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" || len(cb.pasted) != 1 || cb.pasted[0] != "123456" {
		t.Fatalf("POST clipboard = %d (%q) pasted=%v", res.StatusCode, body, cb.pasted)
	}

	res, body = e.do(c, http.MethodGet, "/settings/browser/clipboard", nil, http.Header{"Accept": {"application/json"}})
	var getReply browserClipboardReply
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" || json.Unmarshal([]byte(body), &getReply) != nil || getReply.Text != "copied-from-page" || !getReply.Running {
		t.Fatalf("GET clipboard = %d %q", res.StatusCode, body)
	}

	// Invalid JSON returns 400; oversized body returns 413.
	if res, _ := doJSON(t, c, http.MethodPost, e.srv.URL+"/settings/browser/clipboard", `{bad`); res.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed JSON POST clipboard = %d, want 400", res.StatusCode)
	}
	oversized := `{"text":"` + strings.Repeat("a", 70<<10) + `"}`
	if res, _ := doJSON(t, c, http.MethodPost, e.srv.URL+"/settings/browser/clipboard", oversized); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized POST clipboard = %d, want 413", res.StatusCode)
	}

	// weblogin.ErrNotRunning from implementation returns 409.
	cb.copyErr = weblogin.ErrNotRunning
	if res, _ := e.do(c, http.MethodGet, "/settings/browser/clipboard", nil, nil); res.StatusCode != http.StatusConflict {
		t.Errorf("ErrNotRunning GET clipboard = %d, want 409", res.StatusCode)
	}
	cb.copyErr = nil
	cb.pastErr = weblogin.ErrNotRunning
	if res, _ := doJSON(t, c, http.MethodPost, e.srv.URL+"/settings/browser/clipboard", `{"text":"x"}`); res.StatusCode != http.StatusConflict {
		t.Errorf("ErrNotRunning POST clipboard = %d, want 409", res.StatusCode)
	}
}

func TestBrowserTabPopulatesOTP(t *testing.T) {
	ctx := context.Background()
	src := config.Source{
		LookupEnv: func(string) (string, bool) { return "", false },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	cb := &fakeClipboardBrowser{tabs: []string{"hackerone", "fake"}}
	e, saved, _ := newConfigurationEnv(t, src, func(d *Deps) {
		d.Browser = cb
		d.VNC = &VNC{Addr: "127.0.0.1:1", Dir: t.TempDir()}
	})
	_ = e
	const secret = "JBSWY3DPEHPK3PXP"
	if err := saved.Save(ctx, map[string]*string{"H1_TOTP_SECRET": strPtr(secret)}); err != nil {
		t.Fatal(err)
	}
	s := &server{Deps: Deps{Browser: cb, Accounts: saved}}
	bd := s.browserTab(nil)
	if bd == nil || len(bd.Tabs) != 2 {
		t.Fatalf("browserTab = %+v", bd)
	}
	h1 := bd.Tabs[0]
	if !h1.HasOTP || h1.OTPField != "H1_TOTP_SECRET" || len(strings.ReplaceAll(h1.OTPCode, " ", "")) != 6 || h1.OTPRemaining < 1 || h1.OTPRemaining > 30 {
		t.Errorf("hackerone browserTabRow OTP = %+v", h1)
	}
	if strings.Contains(h1.OTPCode, secret) {
		t.Fatal("browserTabRow leaked raw secret")
	}
	if bd.Tabs[1].HasOTP {
		t.Errorf("fake tab unexpectedly has OTP: %+v", bd.Tabs[1])
	}
	// Extra configured TOTP platforms not present in Browser.Tabs still appear in bd.OTPs.
	if err := saved.Save(ctx, map[string]*string{"CB_TOKEN": strPtr("tok-cb"), "CB_TOTP_SECRET": strPtr(secret)}); err != nil {
		t.Fatal(err)
	}
	bd = s.browserTab(nil)
	if len(bd.OTPs) != 2 || bd.OTPs[0].Name != "hackerone" || bd.OTPs[1].Name != "cyberbay" {
		t.Fatalf("browserTab OTPs = %+v, want [hackerone, cyberbay]", bd.OTPs)
	}
}
