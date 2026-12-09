package web

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
)

func TestTOTPEndpointAndAccountGroupOTPs(t *testing.T) {
	ctx := context.Background()
	src := config.Source{
		LookupEnv: func(string) (string, bool) { return "", false },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	e, saved, _ := newConfigurationEnv(t, src)
	c := e.client()

	const h1Secret = "JBSWY3DPEHPK3PXP"
	const bcSecret = "GEZDGNBVGY3TQOJQ"
	if err := saved.Save(ctx, map[string]*string{
		"H1_TOTP_SECRET": strPtr(h1Secret),
		"BC_EMAIL":       strPtr("hunter@example.com"),
		"BC_PASSWORD":    strPtr("p#ss$word!-unique-7f3a"),
		"BC_TOTP_SECRET": strPtr(bcSecret),
	}); err != nil {
		t.Fatal(err)
	}

	// GET /settings/totp returns live codes with Cache-Control: no-store and no secret leaks.
	res, body := e.do(c, http.MethodGet, "/settings/totp", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /settings/totp = %d %q", res.StatusCode, body)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	for _, secret := range []string{h1Secret, bcSecret} {
		if strings.Contains(body, secret) {
			t.Fatalf("GET /settings/totp leaked secret %q", secret)
		}
	}
	var resp totpResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 2 {
		t.Fatalf("items count = %d, want 2: %+v", len(resp.Items), resp.Items)
	}
	if resp.Items[0].Platform != "hackerone" || resp.Items[0].Field != "H1_TOTP_SECRET" ||
		len(resp.Items[0].Code) != 6 || resp.Items[0].Formatted != resp.Items[0].Code[:3]+" "+resp.Items[0].Code[3:] ||
		resp.Items[0].Period != 30 || resp.Items[0].Remaining < 1 || resp.Items[0].Remaining > 30 {
		t.Errorf("unexpected first TOTP item: %+v", resp.Items[0])
	}

	// Filter by ?platform=bugcrowd
	res, body = e.do(c, http.MethodGet, "/settings/totp?platform=bugcrowd", nil, nil)
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || len(resp.Items) != 1 || resp.Items[0].Field != "BC_TOTP_SECRET" {
		t.Fatalf("platform filter = %d %q", res.StatusCode, body)
	}

	// Filter by ?field=H1_TOTP_SECRET
	res, body = e.do(c, http.MethodGet, "/settings/totp?field=H1_TOTP_SECRET", nil, nil)
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || len(resp.Items) != 1 || resp.Items[0].Platform != "hackerone" {
		t.Fatalf("field filter = %d %q", res.StatusCode, body)
	}

	// Non-matching filter returns empty array, not null.
	res, body = e.do(c, http.MethodGet, "/settings/totp?platform=unknown", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"items": []`) && !strings.Contains(body, `"items":[]`) {
		t.Fatalf("unknown filter = %d %q, want empty items array", res.StatusCode, body)
	}

	// Read-only install hides /settings/totp with 404.
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true; d.Accounts = saved })
	if res, _ := ro.do(ro.client(), http.MethodGet, "/settings/totp", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("read-only GET /settings/totp = %d, want 404", res.StatusCode)
	}

	// Without Accounts wired, /settings/totp returns 404.
	noAcc := newTestEnv(t)
	if res, _ := noAcc.do(noAcc.client(), http.MethodGet, "/settings/totp", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("no-accounts GET /settings/totp = %d, want 404", res.StatusCode)
	}

	// Verify populateAccountGroupOTPs populates Website (HackerOne) and Modes (Bugcrowd).
	s := &server{Accounts: saved}
	fields, err := saved.Fields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h1Group := accountGroup{Key: config.GroupHackerOne, Platform: true}
	bcGroup := accountGroup{Key: config.GroupBugcrowd, Platform: true}
	for _, f := range fields {
		switch f.Group {
		case config.GroupHackerOne:
			h1Group.Fields = append(h1Group.Fields, fieldView(f, nil))
		case config.GroupBugcrowd:
			bcGroup.Fields = append(bcGroup.Fields, fieldView(f, nil))
		}
	}
	h1Group.prepareMethods(nil)
	bcGroup.prepareMethods(nil)
	groups := []accountGroup{h1Group, bcGroup}
	s.populateAccountGroupOTPs(ctx, groups)

	var gotH1, gotBC accountField
	for _, f := range groups[0].Website {
		if f.Name == "H1_TOTP_SECRET" {
			gotH1 = f
		}
	}
	for _, m := range groups[1].Modes {
		for _, f := range m.Fields {
			if f.Name == "BC_TOTP_SECRET" {
				gotBC = f
			}
		}
	}
	if gotH1.OTPCode == "" || gotH1.OTPPlatform != "hackerone" || gotH1.OTPRemaining < 1 || gotH1.OTPRemaining > 30 {
		t.Errorf("HackerOne Website OTP not populated: %+v", gotH1)
	}
	if gotBC.OTPCode == "" || gotBC.OTPPlatform != "bugcrowd" || gotBC.OTPRemaining < 1 || gotBC.OTPRemaining > 30 {
		t.Errorf("Bugcrowd Mode OTP not populated: %+v", gotBC)
	}
	if strings.Contains(gotH1.OTPCode, h1Secret) || strings.Contains(gotBC.OTPCode, bcSecret) {
		t.Fatal("accountField OTPCode exposed secret")
	}
}

func strPtr(s string) *string { return &s }
