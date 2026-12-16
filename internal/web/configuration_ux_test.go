package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Form controls are collected by their actual HTML owner, not by the field
// catalog. Moving a field outside the form must make its saved value disappear.
func configurationForm(t *testing.T, body, formID string, values map[string]string) url.Values {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var form *html.Node
	walkHTML(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "form" && attrVal(n, "id") == formID {
			form = n
		}
	})
	if form == nil {
		t.Fatalf("form %s missing", formID)
	}
	result := url.Values{}
	walkHTML(doc, func(n *html.Node) {
		if n.Type != html.ElementNode || (n.Data != "input" && n.Data != "select" && n.Data != "textarea") {
			return
		}
		name := attrVal(n, "name")
		if name == "" {
			return
		}
		owner := attrVal(n, "form")
		belongs := owner == formID
		if owner == "" {
			for p := n.Parent; p != nil; p = p.Parent {
				if p.Data == "form" {
					belongs = p == form
					break
				}
			}
		}
		if !belongs || hasAttribute(n, "disabled") {
			return
		}
		for p := n.Parent; p != nil && p != form; p = p.Parent {
			if p.Data == "fieldset" && hasAttribute(p, "disabled") {
				return
			}
		}
		if replacement, ok := values[name]; ok {
			result.Set(name, replacement)
			return
		}
		value := attrVal(n, "value")
		switch n.Data {
		case "input":
			kind := attrVal(n, "type")
			if (kind == "checkbox" || kind == "radio") && !hasAttribute(n, "checked") {
				return
			}
		case "select":
			var first, chosen *html.Node
			walkHTML(n, func(option *html.Node) {
				if option.Type == html.ElementNode && option.Data == "option" {
					if first == nil {
						first = option
					}
					if hasAttribute(option, "selected") {
						chosen = option
					}
				}
			})
			if chosen == nil {
				chosen = first
			}
			if chosen == nil {
				return
			}
			value = attrVal(chosen, "value")
		default:
			value = visibleConfigurationText(n)
		}
		result.Add(name, value)
	})
	return result
}

func hasAttribute(n *html.Node, name string) bool {
	for _, a := range n.Attr {
		if a.Key == name {
			return true
		}
	}
	return false
}

func visibleConfigurationText(n *html.Node) string {
	if n.Type == html.ElementNode && (n.Data == "script" || n.Data == "style") {
		return ""
	}
	var out strings.Builder
	if n.Type == html.TextNode {
		out.WriteString(n.Data)
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		out.WriteString(visibleConfigurationText(c))
		out.WriteByte(' ')
	}
	return strings.Join(strings.Fields(out.String()), " ")
}

func TestConfigurationPagesUseFunctionalCopy(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	for _, path := range []string{"/settings?tab=accounts", "/settings?tab=application", "/settings", "/settings?tab=display", "/llm"} {
		res, body := e.do(e.client(), http.MethodGet, path, nil, http.Header{"Cookie": {"hd_lang=zh"}})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d", path, res.StatusCode)
		}
		doc, err := html.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		text := visibleConfigurationText(doc)
		for _, unwanted := range []string{".env", "GBF_TOTP_SECRET", "HUNTDECK_", "GBF_EMAIL", "INS_TOKEN", "Saved overrides"} {
			if strings.Contains(text, unwanted) {
				t.Errorf("%s exposes implementation copy %q", path, unwanted)
			}
		}
		if strings.Contains(body, envToken) {
			t.Fatal("a stored secret reached a page")
		}
	}
}

func TestModelSettingsSubmitTheRenderedForm(t *testing.T) {
	e, saved, rs := newAccountsEnv(t)
	_, body := e.do(e.client(), http.MethodGet, "/llm", nil, nil)
	form := configurationForm(t, body, "llm-save", map[string]string{
		"HUNTDECK_AI_BASE_URL": "https://model.example/v1", "HUNTDECK_AI_MODEL": "fixture-model", "HUNTDECK_AI_KEY": "fixture-model-key",
	})
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/llm?msg=accounts-saved" {
		t.Fatalf("model save: %d to %s", res.StatusCode, res.Header.Get("Location"))
	}
	cfg, err := saved.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AIBaseURL != "https://model.example/v1" || cfg.AIModel != "fixture-model" || cfg.AIKey.Reveal() != "fixture-model-key" {
		t.Fatal("the rendered model form did not save its fields")
	}
	if len(rs.asked) != 1 || rs.asked[0] {
		t.Fatal("model change did not request a safe apply")
	}
	_, body = e.do(e.client(), http.MethodGet, "/llm", nil, nil)
	if strings.Contains(body, "fixture-model-key") || !strings.Contains(body, "Waiting to apply") {
		t.Fatal("model secrets or apply state are wrong")
	}
	if !strings.Contains(body, `form="llm-test" class="small secondary" disabled`) {
		t.Fatal("a pending model can test the old runtime")
	}
}

func TestAccountValidationRetainsDraftWithoutSecrets(t *testing.T) {
	e, saved, _ := newAccountsEnv(t)
	form := url.Values{"group": {"gobugfree"}, "GBF_EMAIL": {"draft@example.com"}, "GBF_PASSWORD": {"new-secret-do-not-echo"}, "GBF_RATE": {"900"}}
	res, body := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid form status=%d", res.StatusCode)
	}
	if !strings.Contains(body, `value="draft@example.com"`) || !strings.Contains(body, "Enter a number within the range shown below.") {
		t.Fatal("validation lost the non-secret draft or its field hint")
	}
	if strings.Contains(body, "new-secret-do-not-echo") {
		t.Fatal("a new secret was echoed in an error page")
	}
	cfg, err := saved.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GObugfree.Email != "" || cfg.GObugfree.Password.Reveal() != "" {
		t.Fatal("invalid settings partially persisted")
	}
	res, body = e.do(e.client(), http.MethodPost, "/settings/accounts", form, http.Header{"Accept": {"application/json"}})
	var answer accountSaveResponse
	if err = json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusBadRequest || answer.Error != "validation" || answer.Fields["GBF_RATE"] != "number" {
		t.Fatalf("missing typed field error: status=%d", res.StatusCode)
	}
	if strings.Contains(body, "new-secret-do-not-echo") || strings.Contains(body, "draft@example.com") {
		t.Fatal("the validation JSON echoed submitted values")
	}
}

func TestConnectionChangesPreserveOtherCredentialsAndLimits(t *testing.T) {
	e, saved, _ := newAccountsEnv(t)
	ctx := context.Background()
	value := func(s string) *string { return &s }
	if err := saved.Save(ctx, map[string]*string{"GBF_EMAIL": value("saved@example.com"), "GBF_PASSWORD": value("saved-password"), "GBF_TOKEN": value("saved-token"), "GBF_RATE": value("2")}); err != nil {
		t.Fatal(err)
	}
	_, body := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
	form := configurationForm(t, body, "config-gobugfree", map[string]string{"GBF_RATE": "3"})
	form.Set("connect", "1")
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("tuning save: %d", res.StatusCode)
	}
	cfg, err := saved.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GObugfree.Token.Reveal() != "saved-token" || cfg.GObugfree.Password.Reveal() != "saved-password" || cfg.GObugfree.Email != "saved@example.com" || cfg.GObugfree.Rate != 3 {
		t.Fatal("changing request limits lost another stored login method")
	}
	// Switching between authenticated connection methods preserves *_TOTP_SECRET.
	if err := saved.Save(ctx, map[string]*string{"GBF_TOTP_SECRET": value("JBSWY3DPEHPK3PXP")}); err != nil {
		t.Fatal(err)
	}
	form.Set("connection_method", "api")
	res, _ = e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch to api: %d", res.StatusCode)
	}
	cfg, err = saved.Config(ctx)
	if err != nil || cfg.GObugfree.TOTPSecret.Reveal() != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("switching to api cleared GBF_TOTP_SECRET: err=%v set=%v", err, cfg.GObugfree.TOTPSecret != "")
	}
	// Only switching to public access removes every authentication method including 2FA.
	form.Set("connection_method", "public")
	res, _ = e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("public save: %d", res.StatusCode)
	}
	cfg, err = saved.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.GObugfree.PublicOnly || cfg.GObugfree.Email != "" || cfg.GObugfree.Password.Reveal() != "" || cfg.GObugfree.Token.Reveal() != "" {
		t.Fatal("switching to public access retained an authentication method")
	}
	res, _ = e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {"gobugfree"}, "disconnect": {"1"}, "GBF_RATE": {"4"}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("disconnect: %d", res.StatusCode)
	}
	cfg, err = saved.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GObugfree.Enabled() || cfg.GObugfree.Rate != 3 || cfg.Intigriti.Token.Reveal() != envToken {
		t.Fatal("disconnect did not preserve unrelated settings")
	}
}

func TestAccessPasswordWhitespaceAndPendingState(t *testing.T) {
	e, saved, rs := newAccountsEnv(t)
	password := "  fixture access password  "
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {config.GroupAccess}, "HUNTDECK_PASSWORD": {password}, "confirm_HUNTDECK_PASSWORD": {"different"}}, nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatal("mismatched access passwords were accepted")
	}
	cfg, err := saved.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password.Reveal() != "" {
		t.Fatal("a rejected password change persisted")
	}
	res, _ = e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {config.GroupAccess}, "HUNTDECK_PASSWORD": {password}, "confirm_HUNTDECK_PASSWORD": {password}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("password save: %d", res.StatusCode)
	}
	if len(rs.asked) != 0 {
		t.Fatalf("saving only the access password triggered a restart: %v", rs.asked)
	}
	cfg, err = saved.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password.Reveal() != password {
		t.Fatal("password whitespace changed during saving")
	}
	res, _ = e.do(e.client(), http.MethodGet, "/settings?tab=application", nil, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login?next=%2Fsettings%3Ftab%3Dapplication" {
		t.Fatalf("password did not take effect immediately: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	jar, _ := cookiejar.New(nil)
	authed := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, _ = e.do(authed, http.MethodPost, "/login", url.Values{"password": {password}, "next": {"/settings?tab=application"}}, nil)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=application" {
		t.Fatalf("login with saved password failed: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, body := e.do(authed, http.MethodGet, "/settings?tab=application", nil, nil)
	if res.StatusCode != http.StatusOK || strings.Contains(body, password) || strings.Contains(body, "data-restart") || !strings.Contains(body, `id="acct-access" data-config-state="Password protection enabled"`) {
		t.Fatalf("password displayed, pending restart shown, or access state not active: status=%d", res.StatusCode)
	}
}

func TestReconnectUnchangedSettingsStillSchedulesVerification(t *testing.T) {
	e, saved, rs := newAccountsEnv(t)
	_, body := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
	form := configurationForm(t, body, "config-intigriti", nil)
	form.Set("connect", "1")
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "accounts-reconnecting") {
		t.Fatalf("unchanged connect did nothing: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if len(rs.asked) != 1 || rs.asked[0] {
		t.Fatal("reconnect did not wait for active work")
	}
	polled, err := saved.TakePollAfterRestart(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(polled) != 1 || polled[0] != "intigriti" {
		t.Fatal("reconnect did not schedule verification")
	}
}

func TestOldSuccessDoesNotVerifyChangedCredentials(t *testing.T) {
	e, saved, _ := newAccountsEnv(t)
	ctx := context.Background()
	token := "replacement-token"
	if err := saved.Save(ctx, map[string]*string{"IT_TOKEN": &token}); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	credential := platform.Credential{Name: "API token", LastOK: &old}
	p := PlatformInfo{Name: "intigriti", Credentials: func() []platform.Credential { return []platform.Credential{credential} }}
	s := &server{Deps: Deps{Accounts: saved, Store: e.store}}
	runs := []store.Run{{Platform: "intigriti", Status: store.RunOK, StartedAt: old}}
	line := s.signIns(p, runs, nil)
	if len(line) != 1 || line[0].State == "ok" {
		t.Fatal("old success verified replacement credentials")
	}
	current := time.Now()
	credential.LastOK = &current
	if got := s.signIns(p, runs, nil); len(got) != 1 || got[0].State != "ok" {
		t.Fatal("a current connection result was not recognized")
	}
}

func TestMissingTwoFactorUsesActionableCopy(t *testing.T) {
	failure := "gobugfree: website login: the account asks for a 2FA code; set GBF_TOTP_SECRET; fixture-private-detail"
	s := &server{}
	p := PlatformInfo{Name: "gobugfree", Credentials: func() []platform.Credential {
		return []platform.Credential{{Name: "Website login", Failure: failure, Stuck: true}}
	}}
	lines := s.signIns(p, nil, nil)
	if len(lines) != 1 || lines[0].Problem != "" || lines[0].ProblemKey == "" || lines[0].ActionURL != "/settings?tab=accounts#acct-GBF_TOTP_SECRET" {
		t.Fatal("2FA did not provide a product action")
	}
	if strings.Contains(lines[0].ProblemKey, "GBF_") || strings.Contains(lines[0].ProblemKey, "fixture-private-detail") {
		t.Fatal("raw provider details reached the user message")
	}
}

func TestConfigurationReturnKeepsSelectedWorkflow(t *testing.T) {
	e, saved, _ := newAccountsEnv(t)
	back := "/scan?program=fake%2Facme&target=api.acme.example&from=%2Fqueue%3Fone%3D1"
	page := "/settings?tab=accounts&from=" + url.QueryEscape(back)
	_, body := e.do(e.client(), http.MethodGet, page, nil, nil)
	form := configurationForm(t, body, "config-scan", map[string]string{"HUNTDECK_SCAN_KEY": "ssk_fixture_key"})
	if form.Get("from") != back {
		t.Fatal("the rendered form dropped the selected workflow")
	}
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("connection save: %d", res.StatusCode)
	}
	location, err := url.Parse(res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Path != "/settings" || location.Query().Get("from") != back {
		t.Fatal("configuration save lost the selection or returned to a global scan")
	}
	cfg, err := saved.Config(context.Background())
	if err != nil || cfg.ScanKey.Reveal() != "ssk_fixture_key" {
		t.Fatal("navigation context prevented saving the connection")
	}
	for _, invalid := range []string{"https://evil.example/scan", "//evil.example/scan", "/scan/../settings", "/scan/handoff", "/scan\r\nLocation: https://evil.example", "/scan\\evil"} {
		if safeAccountReturn(invalid) != "" {
			t.Errorf("unsafe return accepted: %q", invalid)
		}
	}
}

func TestConfigurationControlsUseChoices(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	for _, tc := range []struct {
		path  string
		names []string
	}{
		{"/settings?tab=accounts", []string{"HUNTDECK_DECISION_PROVIDER"}},
		{"/settings?tab=application", []string{"HUNTDECK_LANGUAGE", "HUNTDECK_LOG_LEVEL", "HUNTDECK_LOG_FORMAT", "HUNTDECK_VNC"}},
	} {
		_, body := e.do(e.client(), http.MethodGet, tc.path, nil, nil)
		doc, err := html.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range tc.names {
			found := false
			walkHTML(doc, func(n *html.Node) {
				if n.Type == html.ElementNode && attrVal(n, "name") == name {
					if n.Data != "select" {
						t.Errorf("%s is not a choice control", name)
					}
					found = true
				}
			})
			if !found {
				t.Errorf("%s is missing from %s", name, tc.path)
			}
		}
	}
}

func TestAccountPasswordIsNotTrimmed(t *testing.T) {
	e, saved, _ := newAccountsEnv(t)
	password := "  fixture platform password  "
	res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {"gobugfree"}, "GBF_EMAIL": {"person@example.com"}, "GBF_PASSWORD": {password}}, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("platform save: %d", res.StatusCode)
	}
	cfg, err := saved.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GObugfree.Password.Reveal() != password {
		t.Fatal("platform password whitespace was changed")
	}
}

func TestSelectedHandoffOpensScopedConnectionSettings(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	selection := "/scan?" + url.Values{"program": {"fake/acme"}, "target": {"*.acme.example"}, "from": {"/queue?platform=fake&page=2"}}.Encode()
	res, body := e.do(e.client(), http.MethodGet, selection, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("selected handoff: %d", res.StatusCode)
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var settingsURL string
	walkHTML(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" && strings.Contains(attrVal(n, "href"), "#acct-scan") {
			settingsURL = attrVal(n, "href")
		}
	})
	parsed, err := url.Parse(settingsURL)
	if err != nil || parsed.Path != "/settings" || parsed.Query().Get("from") != selection {
		t.Fatal("the actual connection link lost the selected program or target")
	}
	res, body = e.do(e.client(), http.MethodGet, settingsURL, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("connection settings: %d", res.StatusCode)
	}
	form := configurationForm(t, body, "config-scan", map[string]string{"HUNTDECK_SCAN_KEY": "ssk_scoped_fixture"})
	res, _ = e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
	parsed, err = url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusSeeOther || parsed.Query().Get("from") != selection {
		t.Fatal("saving the connection lost the original selection")
	}
}
