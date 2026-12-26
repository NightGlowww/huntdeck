package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/onepassword"
)

func loginVaultFixture() *fakeOnePasswordClient {
	f := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{{ID: "v", Title: "Logins"}}, items: map[string][]onepassword.ItemSummary{},
		full: map[string]onepassword.Item{}, resolved: map[string]string{},
	}
	for _, summary := range []onepassword.ItemSummary{
		{ID: "wrong", Title: "My ABC bank"},
		{ID: "test", Title: "Bugcrowd", Tags: []string{"huntdeck-test-cred"}},
		{ID: "bc", Title: "Bugcrowd"},
		{ID: "cb", Title: "My researcher account", URLs: []string{"https://community.cyberbay.tech/"}},
		{ID: "gbf1", Title: "GObugfree"},
		{ID: "gbf2", Title: "GObugfree secondary"},
		{ID: "ai", Title: "OpenAI"},
		{ID: "it", Title: "Intigriti"},
	} {
		summary.VaultID = "v"
		summary.Category = "LOGIN"
		fields := []onepassword.ItemField{
			{ID: "u", Label: "username", Type: "String", Value: "user@example.com"},
			{ID: "p", Label: "password", Type: "Concealed", Value: "fixture_password"},
			{ID: "o", Label: "one-time password", Type: "Totp", TOTP: "123456"},
		}
		f.items["v"] = append(f.items["v"], summary)
		f.full["v/"+summary.ID] = onepassword.Item{ItemSummary: summary, Fields: fields}
		prefix := "op://v/" + summary.ID + "/"
		f.resolved[prefix+"u"] = "user@example.com"
		f.resolved[prefix+"p"] = "fixture_password"
		f.resolved[prefix+"o?attribute=otp"] = "123456"
	}
	return f
}

func TestOnePasswordPlatformLogins(t *testing.T) {
	f := loginVaultFixture()
	e, saved, rs := newOnePasswordSavedEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_test", "BC_PUBLIC_ONLY": "true", "HUNTDECK_AI_KEY": "leave-local",
	}, func(d *Deps) { d.OnePassword = f })
	c := e.client()
	res, body := e.do(c, http.MethodGet, "/settings/1password/discover?scope=logins&vault=v", nil, nil)
	var scan onePasswordDiscoverResponse
	if res.StatusCode != 200 || json.Unmarshal([]byte(body), &scan) != nil || strings.Contains(body, "fixture_password") || strings.Contains(body, "123456") || strings.Contains(body, "user@example.com") {
		t.Fatal("expected a metadata-only account preview")
	}
	bindings := map[string]string{}
	for _, m := range scan.Matches {
		if len(m.Suggestions) == 0 {
			continue
		}
		if m.Group != "bugcrowd" && m.Group != "cyberbay" || (m.ItemID != "bc" && m.ItemID != "cb") {
			t.Fatalf("unexpected match %s / %s", m.Group, m.ItemID)
		}
		for _, sg := range m.Suggestions {
			bindings[sg.Field] = sg.OpRef
		}
	}
	if len(bindings) != 6 || bindings["BC_TOTP_SECRET"] != "op://v/bc/o?attribute=otp" || bindings["CB_PASSWORD"] != "op://v/cb/p" {
		t.Fatal("expected both complete platform logins")
	}
	apply := func(values map[string]string) int {
		payload, _ := json.Marshal(map[string]any{"login_vault": "v", "bindings": values})
		h := http.Header{"Origin": {e.srv.URL}, "Content-Type": {"application/json"}}
		r, _ := doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/bind-bulk", string(payload), h)
		return r.StatusCode
	}
	if apply(map[string]string{"HUNTDECK_AI_KEY": "op://v/ai/p"}) == 200 {
		t.Fatal("a platform-only request replaced an integration")
	}
	if apply(map[string]string{"BC_EMAIL": bindings["BC_EMAIL"], "BC_PASSWORD": "op://v/test/p"}) == 200 {
		t.Fatal("mixed two accounts")
	}
	f.resolved["op://v/cb/o?attribute=otp"] = "invalid"
	if apply(bindings) == 200 {
		t.Fatal("accepted broken live code")
	}
	before, err := saved.Config(t.Context())
	if err != nil || !before.Bugcrowd.PublicOnly || before.Bugcrowd.Email != "" || len(rs.asked) != 0 {
		t.Fatal("failed validation changed the active setup")
	}
	f.resolved["op://v/cb/o?attribute=otp"] = "123456"
	if status := apply(bindings); status != 200 {
		t.Fatalf("binding status = %d", status)
	}
	after, err := saved.Config(t.Context())
	if err != nil || after.Bugcrowd.PublicOnly || after.Bugcrowd.Email != "op://v/bc/u" || after.CyberBay.Password.Reveal() != "op://v/cb/p" || after.AIKey.Reveal() != "leave-local" || len(rs.asked) != 1 {
		t.Fatal("expected one save and restart for the selected platforms only")
	}
}

func TestLoginPreviewKeepsUnmatchedLocalCredentialsSeparate(t *testing.T) {
	f := loginVaultFixture()
	e, saved, rs := newOnePasswordSavedEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_test", "BC_SESSION": "original-session", "CB_TOKEN": "existing-token",
	}, func(d *Deps) { d.OnePassword = f })
	res, body := e.do(e.client(), http.MethodGet, "/settings/1password/discover?scope=logins&vault=v", nil, nil)
	var scan onePasswordDiscoverResponse
	if res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &scan) != nil {
		t.Fatal("preview did not load")
	}
	blocked := 0
	for _, m := range scan.Matches {
		if m.Group != "bugcrowd" && m.Group != "cyberbay" {
			continue
		}
		if len(m.Suggestions) != 0 || m.Problem == "" {
			t.Errorf("%s combined a new login with an existing session or token", m.Group)
		} else {
			blocked++
		}
	}
	cfg, err := saved.Config(t.Context())
	if blocked != 2 || err != nil || cfg.Bugcrowd.Session.Reveal() != "original-session" || cfg.CyberBay.Token.Reveal() != "existing-token" || len(rs.asked) != 0 {
		t.Fatal("expected two conflicts without saving or restarting")
	}
}
