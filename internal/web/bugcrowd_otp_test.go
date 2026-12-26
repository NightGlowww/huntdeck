package web

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/onepassword"
)

func TestBugcrowdOTPFeedback(t *testing.T) {
	for _, tc := range []struct{ problem, target string }{
		{"bugcrowd: 1Password could not provide a six-digit TOTP code", "/1password"},
		{"Bugcrowd offered no authenticator-app option", "/settings?tab=browser"},
		{"Bugcrowd asked for an authenticator-app code; set BC_TOTP_SECRET", "/settings?tab=accounts#acct-BC_TOTP_SECRET"},
	} {
		line := signIn{Problem: tc.problem}
		connectionProblem(&line, "bugcrowd")
		if line.ActionURL != tc.target || line.Problem != "" {
			t.Errorf("action %q, want %q with no raw error", line.ActionURL, tc.target)
		}
	}
}

func TestBugcrowdOTPBindingForm(t *testing.T) {
	const ref = "op://vault/login/otp?attribute=otp"
	summary := onepassword.ItemSummary{ID: "login", VaultID: "vault", Title: "Bugcrowd"}
	fake := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{{ID: "vault", Title: "Test"}},
		items:  map[string][]onepassword.ItemSummary{"vault": {summary}},
		full: map[string]onepassword.Item{"vault/login": {ItemSummary: summary, Fields: []onepassword.ItemField{
			{ID: "username", Type: "String", Title: "username", Value: "user@example.com"},
			{ID: "password", Type: "Concealed", Title: "password", Value: "private-fixture"},
			{ID: "otp", Type: "Totp", Title: "One-time password", TOTP: "012345"},
		}}},
	}
	e, saved, _ := newOnePasswordSavedEnv(t, map[string]string{"HUNTDECK_1PASSWORD_TOKEN": "ops_fixture", "BC_PUBLIC_ONLY": "true"}, func(d *Deps) { d.OnePassword = fake })
	for _, path := range []string{"/settings/1password/item-fields?vault=vault&group=bugcrowd&item=login", "/settings/1password/discover?vault=vault"} {
		res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, ref) || !strings.Contains(body, "BC_TOTP_SECRET") || strings.Contains(body, "012345") || strings.Contains(body, "private-fixture") {
			t.Fatalf("%s: expected a metadata-only live-code binding (HTTP %d)", path, res.StatusCode)
		}
	}
	path, err := browser.Find("")
	if err != nil {
		t.Skip("no Chrome:", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	b, err := browser.Start(ctx, browser.Options{Path: path, Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	p, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Navigate(ctx, e.srv.URL+"/settings?tab=accounts#acct-bugcrowd"); err != nil {
		t.Fatal(err)
	}
	wait := func(expr string) {
		t.Helper()
		if _, err := p.WaitFor(ctx, expr+" ? 'ok' : ''", 5*time.Second); err != nil {
			t.Fatalf("form did not reach %s: %v", expr, err)
		}
	}
	wait(`document.readyState === 'complete' && document.querySelector('#config-bugcrowd [data-op-bind]')`)
	if err := p.Eval(ctx, `document.querySelector('#config-bugcrowd [data-op-bind]').open=true`, nil); err != nil {
		t.Fatal(err)
	}
	wait(`document.querySelector('#config-bugcrowd [data-op-map-field="BC_TOTP_SECRET"]')?.value.endsWith('?attribute=otp')`)
	if err := p.Eval(ctx, `document.querySelector('#config-bugcrowd [data-op-apply]').click()`, nil); err != nil {
		t.Fatal(err)
	}
	wait(`document.querySelector('#method-bugcrowd').value === 'login' && document.querySelector('#acct-BC_TOTP_SECRET').value.endsWith('?attribute=otp')`)
	// Wait past the local QR/base32 preview debounce. References must not be
	// sent to the setup-key parser or display a spurious validation error.
	var valid bool
	if err := p.Eval(ctx, `new Promise(resolve => setTimeout(() => resolve(
		document.querySelector('#config-bugcrowd [data-totp-parse-status]').hidden &&
		!performance.getEntriesByType('resource').some(e=>e.name.includes('/settings/totp/parse'))
	),650))`, &valid); err != nil || !valid {
		t.Fatal("the live reference was treated as a setup key")
	}
	if err := p.Eval(ctx, `document.querySelector('#config-bugcrowd [name=connect]').click()`, nil); err != nil {
		t.Fatal(err)
	}
	wait(`document.querySelector('#config-bugcrowd .op-chip')`)
	cfg, err := saved.Config(ctx)
	if err != nil || cfg.Bugcrowd.Email != "op://vault/login/username" || cfg.Bugcrowd.Password.Reveal() != "op://vault/login/password" || cfg.Bugcrowd.TOTPSecret.Reveal() != ref || cfg.Bugcrowd.PublicOnly {
		t.Fatal("the login should retain only the three selected 1Password references")
	}
}
