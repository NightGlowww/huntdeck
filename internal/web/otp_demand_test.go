package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// Page views and background refreshes must never amplify a vault lookup.
func TestRemoteOTPReadBudget(t *testing.T) {
	env := map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_test",
		"BC_EMAIL":                 "demo@example.com", "BC_PASSWORD": "fixture", "BC_TOTP_SECRET": "op://v/a/code?attribute=otp",
		"H1_TOTP_SECRET": "op://v/b/code?attribute=otp",
		"GBF_EMAIL":      "demo@example.com", "GBF_PASSWORD": "fixture", "GBF_TOTP_SECRET": "op://v/c/secret",
		"YWH_EMAIL": "example@example.net", "YWH_PASSWORD": "fixture", "YWH_TOTP_SECRET": "JBSWY3DPEHPK3PXP",
	}
	e, saved, _ := newOnePasswordSavedEnv(t, env, func(d *Deps) {
		d.Browser = &fakeClipboardBrowser{tabs: []string{"bugcrowd", "hackerone", "gobugfree", "yeswehack"}}
	})
	var mu sync.Mutex
	var reads []string
	saved.SetOnePasswordResolver(func(_ context.Context, ref string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		reads = append(reads, ref)
		switch ref {
		case env["BC_TOTP_SECRET"]:
			return "012345", nil
		case env["GBF_TOTP_SECRET"]:
			return "JBSWY3DPEHPK3PXP", nil
		default:
			return "", errors.New("provider detail must stay private")
		}
	})
	for _, tc := range []struct {
		path, ref string
		show      bool
	}{
		{"/settings?tab=accounts", "", false},
		{"/settings?tab=browser", "", false},
		{"/settings/totp", "", false},
		{"/settings/totp?field=BC_TOTP_SECRET", env["BC_TOTP_SECRET"], true},
		{"/settings/totp?platform=bugcrowd", env["BC_TOTP_SECRET"], true},
		{"/settings/totp?field=YWH_TOTP_SECRET", "", false},
		{"/settings/totp?platform=bugcrowd&field=H1_TOTP_SECRET", "", false},
		{"/settings/totp?field=not-a-field", "", false},
		{"/settings/totp?field=H1_TOTP_SECRET", env["H1_TOTP_SECRET"], false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			mu.Lock()
			reads = nil
			mu.Unlock()
			res, body := e.do(e.client(), http.MethodGet, tc.path, nil, nil)
			mu.Lock()
			defer mu.Unlock()
			t.Logf("vault reads %d", len(reads))
			if res.StatusCode != http.StatusOK || strings.Contains(body, "provider detail") || (strings.Contains(body, "012 345") || strings.Contains(body, "012345")) != tc.show {
				t.Errorf("unexpected code visibility or status %d", res.StatusCode)
			}
			if tc.ref == "" && len(reads) != 0 || tc.ref != "" && (len(reads) != 1 || reads[0] != tc.ref) {
				t.Errorf("expected only the selected field to be read")
			}
			if strings.HasPrefix(tc.path, "/settings?") && strings.Count(body, "data-otp-request") != 3 {
				t.Error("expected three on-demand controls")
			}
		})
	}
}
