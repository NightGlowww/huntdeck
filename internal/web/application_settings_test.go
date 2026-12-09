package web

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestApplicationSettingsHaveASeparateReachableTab(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	_, accounts := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
	for _, id := range []string{"acct-hackerone", "acct-gobugfree", "acct-network", "acct-scan", "acct-jev"} {
		if !strings.Contains(accounts, `id="`+id+`"`) {
			t.Errorf("established connection %s moved unexpectedly", id)
		}
	}
	for _, group := range []string{config.GroupAccess, config.GroupDisplay, config.GroupBrowser, config.GroupSources, config.GroupDeployment} {
		if strings.Contains(accounts, `id="acct-`+group+`"`) {
			t.Errorf("application group %s is still buried in accounts", group)
		}
	}
	if !strings.Contains(accounts, `href="/settings?tab=application"`) {
		t.Fatal("the application tab is not reachable")
	}
	res, application := e.do(e.client(), http.MethodGet, "/settings?tab=application", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("application page: %d", res.StatusCode)
	}
	doc, err := html.Parse(strings.NewReader(application))
	if err != nil {
		t.Fatal(err)
	}
	var groups []string
	walkHTML(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "section" && hasClass(n, "acct") {
			groups = append(groups, attrVal(n, "id"))
		}
	})
	if strings.Join(groups, ",") != "acct-access,acct-display,acct-browser,acct-sources,acct-deployment" {
		t.Fatalf("application groups/order: %v", groups)
	}
	if strings.Contains(application, `class="integration-status-strip account-status"`) {
		t.Fatal("connection statistics push the access controls down the application page")
	}
}

func TestApplicationSettingsSaveAndErrorReturnToTheirTab(t *testing.T) {
	for _, tc := range []struct{ group, field, value string }{
		{config.GroupAccess, "HUNTDECK_PASSWORD", "fixture access password"},
		{config.GroupDisplay, "HUNTDECK_LANGUAGE", "zh"},
		{config.GroupBrowser, "HUNTDECK_VNC", "false"},
		{config.GroupSources, "HUNTDECK_SOURCES", "examplefeed=https://feeds.example.com/programs.json"},
		{config.GroupDeployment, "HUNTDECK_LOG_LEVEL", "debug"},
	} {
		t.Run(tc.group, func(t *testing.T) {
			e, _, _ := newAccountsEnv(t)
			back := "/scan?program=fake%2Facme&target=*.acme.example"
			form := url.Values{"group": {tc.group}, tc.field: {tc.value}, "from": {back}}
			if tc.group == config.GroupAccess {
				form.Set("confirm_HUNTDECK_PASSWORD", tc.value)
			}
			res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
			location, err := url.Parse(res.Header.Get("Location"))
			if err != nil || res.StatusCode != http.StatusSeeOther || location.Path != "/settings" || location.Query().Get("tab") != "application" || location.Query().Get("from") != back || location.Fragment != "acct-"+tc.group {
				t.Fatalf("application save return: %d %s", res.StatusCode, res.Header.Get("Location"))
			}
		})
	}
	e, _, _ := newAccountsEnv(t)
	res, body := e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {config.GroupAccess}, "HUNTDECK_PASSWORD": {"fixture password"}, "confirm_HUNTDECK_PASSWORD": {"different"}, "from": {"/scan?program=fake%2Facme"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, `id="config-access"`) || strings.Contains(body, `id="config-gobugfree"`) {
		t.Fatal("application form errors fell back to the accounts tab")
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	active := ""
	walkHTML(doc, func(n *html.Node) {
		if n.Data == "a" && hasClass(n, "on") && attrVal(n, "aria-current") == "page" {
			active = attrVal(n, "href")
		}
	})
	selected, err := url.Parse(active)
	if err != nil || selected.Query().Get("tab") != "application" || selected.Query().Get("from") != "/scan?program=fake%2Facme" {
		t.Fatal("error page selected the wrong settings tab or lost its workflow")
	}
}

func TestAccessPasswordHotAppliesAndClearsWithoutRestart(t *testing.T) {
	const oldPassword = "initial-password-123"
	const newPassword = "updated-password-456"
	src := config.Source{
		LookupEnv: func(k string) (string, bool) {
			if k == "HUNTDECK_PASSWORD" {
				return oldPassword, true
			}
			return "", false
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	e, saved, rs := newConfigurationEnv(t, src, func(d *Deps) { d.Password = oldPassword })
	// Simulate an active poll so any accidental Restart(false) would leave a pending restart.
	rs.waiting = []store.Run{{Platform: "fake", Mode: "quick", Status: store.RunRunning, StartedAt: time.Now().Add(-time.Minute)}}

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, _ := e.do(c, http.MethodPost, "/login", url.Values{"password": {oldPassword}, "next": {"/settings?tab=application"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=application" {
		t.Fatalf("initial login failed: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	u, _ := url.Parse(e.srv.URL)
	var oldCookie string
	for _, ck := range jar.Cookies(u) {
		if ck.Name == sessionCookieName {
			oldCookie = ck.Name + "=" + ck.Value
		}
	}
	if oldCookie == "" {
		t.Fatal("missing initial session cookie")
	}

	// Change only HUNTDECK_PASSWORD: must not trigger a restart and must invalidate old sessions at once.
	res, _ = e.do(c, http.MethodPost, "/settings/accounts", url.Values{
		"group":                     {config.GroupAccess},
		"HUNTDECK_PASSWORD":         {newPassword},
		"confirm_HUNTDECK_PASSWORD": {newPassword},
	}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change failed: %d", res.StatusCode)
	}
	if len(rs.asked) != 0 {
		t.Fatalf("password-only save triggered restart: %v", rs.asked)
	}

	// Both the cleared browser client and a client replaying the raw old cookie must be rejected.
	if res, _ := e.do(c, http.MethodGet, "/settings?tab=application", nil, nil); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login?next=") {
		t.Fatalf("session was not cleared after password change: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(e.client(), http.MethodGet, "/", nil, http.Header{"Cookie": {oldCookie}}); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login?next=%2F" {
		t.Fatalf("old cookie stayed valid after password change: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	if res, _ := e.do(e.client(), http.MethodGet, "/api/v1/status", nil, http.Header{"Cookie": {oldCookie}}); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old cookie accessed API after password change: %d", res.StatusCode)
	}

	// Old password is rejected immediately; new password signs in immediately.
	if res, _ := e.do(c, http.MethodPost, "/login", url.Values{"password": {oldPassword}, "next": {"/"}}, nil); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password still accepted: %d", res.StatusCode)
	}
	res, _ = e.do(c, http.MethodPost, "/login", url.Values{"password": {newPassword}, "next": {"/settings?tab=application"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=application" {
		t.Fatalf("new password was not accepted immediately: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body := e.do(c, http.MethodGet, "/settings?tab=application", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("application settings after re-login: %d", res.StatusCode)
	}
	if strings.Contains(body, "Waiting to apply") || strings.Contains(body, "data-restart") {
		t.Fatal("password-only change showed pending restart banner")
	}
	if !strings.Contains(body, `id="acct-access" data-config-state="Password protection enabled"`) {
		t.Fatal("access group did not show Password protection enabled immediately")
	}

	// Clearing HUNTDECK_PASSWORD opens access immediately without restart.
	res, _ = e.do(c, http.MethodPost, "/settings/accounts", url.Values{
		"group":                   {config.GroupAccess},
		"clear_HUNTDECK_PASSWORD": {"1"},
	}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("password clear failed: %d", res.StatusCode)
	}
	if len(rs.asked) != 0 {
		t.Fatalf("clearing only the password triggered restart: %v", rs.asked)
	}
	cfg, err := saved.Config(context.Background())
	if err != nil || cfg.Password.Reveal() != "" {
		t.Fatalf("password was not cleared: %v", err)
	}
	if res, _ := e.do(e.client(), http.MethodGet, "/", nil, nil); res.StatusCode != http.StatusOK {
		t.Fatalf("root remained gated after clearing password: %d", res.StatusCode)
	}
	if res, _ := e.do(e.client(), http.MethodGet, "/api/v1/status", nil, http.Header{"Authorization": {"Bearer ignored-when-open"}}); res.StatusCode != http.StatusOK {
		t.Fatalf("API remained gated after clearing password: %d", res.StatusCode)
	}
	if res, _ := e.do(e.client(), http.MethodGet, "/login", nil, nil); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("/login did not redirect away when open: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body = e.do(e.client(), http.MethodGet, "/settings?tab=application", nil, nil)
	if res.StatusCode != http.StatusOK || strings.Contains(body, "data-restart") || !strings.Contains(body, `id="acct-access" data-config-state="Password not set"`) {
		t.Fatalf("cleared password state not reflected immediately: status=%d", res.StatusCode)
	}
}

func TestAccessPasswordWithOtherFieldHotAppliesAndRestarts(t *testing.T) {
	e, saved, rs := newAccountsEnv(t)
	const password = "combo-password-123"
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{
		"group":                     {config.GroupAccess},
		"HUNTDECK_PASSWORD":         {password},
		"confirm_HUNTDECK_PASSWORD": {password},
		"HUNTDECK_ALLOWED_HOSTS":    {"hunt.example.com"},
	}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("combined access save failed: %d", res.StatusCode)
	}
	if len(rs.asked) != 1 || rs.asked[0] {
		t.Fatalf("combined save restarts = %v, want [false]", rs.asked)
	}
	cfg, err := saved.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password.Reveal() != password || len(cfg.AllowedHosts) != 1 || cfg.AllowedHosts[0] != "hunt.example.com" {
		t.Fatalf("combined save did not persist both fields: hosts=%v", cfg.AllowedHosts)
	}
	// Password is enforced immediately even while the non-password change awaits restart.
	if res, _ := e.do(e.client(), http.MethodGet, "/", nil, nil); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login?next=%2F" {
		t.Fatalf("password not enforced immediately on combined save: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if res, _ := e.do(c, http.MethodPost, "/login", url.Values{"password": {password}, "next": {"/"}}, nil); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("login with combined saved password failed: %d", res.StatusCode)
	}
}
