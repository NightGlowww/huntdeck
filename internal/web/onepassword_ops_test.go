package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/store"
)

func newOnePasswordSavedEnv(t *testing.T, env map[string]string, with ...func(*Deps)) (*testEnv, *overrides.Saved, *fakeRestarter) {
	t.Helper()
	src := config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	return newConfigurationEnv(t, src, with...)
}

func TestOnePasswordGroupItemsAndFields(t *testing.T) {
	const (
		hmURL = "https://hm.example.workers.dev/secretpath"
		hmKey = "SUPER_SECRET_HM_KEY"
		aiKey = "SUPER_SECRET_AI_KEY"
	)
	fake := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}},
		items: map[string][]onepassword.ItemSummary{
			"v1": {
				{ID: "i-other", VaultID: "v1", Title: "Notes"},
				{ID: "i-ai", VaultID: "v1", Title: "OpenAI API"},
				{ID: "i-hm", VaultID: "v1", Title: "HuntMail Worker"},
			},
		},
		full: map[string]onepassword.Item{
			"v1/i-hm": {
				ItemSummary: onepassword.ItemSummary{ID: "i-hm", VaultID: "v1", Title: "HuntMail Worker"},
				Fields: []onepassword.ItemField{
					{ID: "fu", Label: "Worker URL", Type: "URL", Value: hmURL},
					{ID: "fk", Label: "API Key", Type: "CONCEALED", Value: hmKey},
				},
			},
			"v1/i-ai": {
				ItemSummary: onepassword.ItemSummary{ID: "i-ai", VaultID: "v1", Title: "OpenAI API"},
				Fields: []onepassword.ItemField{
					{ID: "fa", Label: "API Key", Type: "CONCEALED", Value: aiKey},
				},
			},
		},
	}

	e, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
	}, func(d *Deps) { d.OnePassword = fake })
	c := e.client()

	res, body := e.do(c, "GET", "/settings/1password/items?vault=v1&group=ai", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("items?group=ai = %d: %s", res.StatusCode, body)
	}
	var itemsResp onePasswordItemsResponse
	if err := json.Unmarshal([]byte(body), &itemsResp); err != nil {
		t.Fatal(err)
	}
	if len(itemsResp.Items) < 1 || itemsResp.Items[0].ID != "i-ai" || !itemsResp.Items[0].Recommended {
		t.Fatalf("expected i-ai ranked first, got %+v", itemsResp.Items)
	}

	res, body = e.do(c, "GET", "/settings/1password/item-fields?vault=v1&item=i-hm&group=huntmail", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("item-fields?group=huntmail = %d: %s", res.StatusCode, body)
	}
	for _, secret := range []string{hmURL, hmKey} {
		if strings.Contains(body, secret) {
			t.Errorf("item-fields leaked secret %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, `"target_fields"`) || !strings.Contains(body, `"HUNTMAIL_URL"`) || !strings.Contains(body, `"HUNTMAIL_API_KEY"`) {
		t.Errorf("item-fields missing target_fields/suggestions: %s", body)
	}
}

func TestOnePasswordVerifyAllSettingsAndNotifications(t *testing.T) {
	const resolvedSecret = "SUPER_SECRET_RESOLVED_VALUE"
	fake := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}},
		resolved: map[string]string{
			"op://v1/i1/token": resolvedSecret,
			"op://v1/wh/url":   "https://notify.example.com/hook",
		},
		resolveErrs: map[string]error{
			"op://v1/i2/key": errors.New("missing item " + resolvedSecret),
		},
	}

	e, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
		"IH_API_KEY":               "op://v1/i1/token",
		"HUNTDECK_POJIA_KEY":       "op://v1/i2/key",
	}, func(d *Deps) { d.OnePassword = fake })

	if _, err := e.store.SaveNotifyChannel(context.Background(), store.NotifyChannel{
		Name:    "OP Webhook",
		Kind:    store.NotifyWebhook,
		Enabled: true,
		Instant: true,
		Rules:   notify.DefaultRules().JSON(),
		Config:  (notify.Config{URL: "op://v1/wh/url"}).JSON(),
	}); err != nil {
		t.Fatalf("SaveNotifyChannel: %v", err)
	}

	c := e.client()
	h := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}}
	res, body := e.do(c, "POST", "/settings/1password/verify", url.Values{}, h)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("verify = %d: %s", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("verify Cache-Control = %q, want no-store", res.Header.Get("Cache-Control"))
	}
	if strings.Contains(body, resolvedSecret) {
		t.Errorf("verify leaked secret value: %s", body)
	}
	var vr onePasswordVerifyResponse
	if err := json.Unmarshal([]byte(body), &vr); err != nil {
		t.Fatal(err)
	}
	if vr.OK || vr.Total != 3 || vr.Passed != 2 || vr.Failed != 1 {
		t.Fatalf("unexpected verify summary: %+v", vr)
	}
}

func TestOnePasswordDiscoverAndBindBulk(t *testing.T) {
	fake := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}},
		items: map[string][]onepassword.ItemSummary{
			"v1": {
				{ID: "i-ih", VaultID: "v1", Title: "IssueHunt Account"},
				{ID: "i-sc", VaultID: "v1", Title: "ScopeSentry Scanner"},
			},
		},
		full: map[string]onepassword.Item{
			"v1/i-ih": {
				ItemSummary: onepassword.ItemSummary{ID: "i-ih", VaultID: "v1", Title: "IssueHunt Account"},
				Fields:      []onepassword.ItemField{{ID: "fk", Label: "API Key", Type: "CONCEALED", Value: "ih-secret"}},
			},
			"v1/i-sc": {
				ItemSummary: onepassword.ItemSummary{ID: "i-sc", VaultID: "v1", Title: "ScopeSentry Scanner"},
				Fields:      []onepassword.ItemField{{ID: "fs", Label: "MCP Key", Type: "CONCEALED", Value: "sc-secret"}},
			},
		},
	}

	e, rs := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
	}, func(d *Deps) { d.OnePassword = fake })
	c := e.client()

	res, body := e.do(c, "GET", "/settings/1password/discover?vault=v1", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("discover = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, "ih-secret") || strings.Contains(body, "sc-secret") {
		t.Errorf("discover leaked secret value: %s", body)
	}
	if !strings.Contains(body, `"IH_API_KEY"`) || !strings.Contains(body, `"HUNTDECK_SCAN_KEY"`) {
		t.Errorf("discover missing expected matches: %s", body)
	}

	jsonH := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}, "Content-Type": {"application/json"}}
	// Rejects HUNTDECK_PASSWORD and invalid refs.
	if res, _ = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/bind-bulk", `{"bindings":{"HUNTDECK_PASSWORD":"op://v1/i1/pw"}}`, jsonH); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bind-bulk HUNTDECK_PASSWORD = %d, want 400", res.StatusCode)
	}
	if res, _ = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/bind-bulk", `{"bindings":{"IH_API_KEY":"not-an-op-ref"}}`, jsonH); res.StatusCode != http.StatusBadRequest {
		t.Errorf("bind-bulk bad ref = %d, want 400", res.StatusCode)
	}
	// Happy path saves atomically and triggers one restart.
	res, body = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/bind-bulk", `{"bindings":{"IH_API_KEY":"op://v1/i-ih/fk","HUNTDECK_SCAN_KEY":"op://v1/i-sc/fs"}}`, jsonH)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"saved": 2`) {
		t.Fatalf("bind-bulk = %d: %s", res.StatusCode, body)
	}
	rs.mu.Lock()
	asked := len(rs.asked)
	rs.mu.Unlock()
	if asked != 1 {
		t.Errorf("expected 1 restart request, got %d", asked)
	}
}

func TestOnePasswordExportGroup(t *testing.T) {
	const localSecret = "LOCAL_SECRET_POJIA_VALUE_99"
	jsonH := func(origin string) http.Header {
		return http.Header{"Origin": {origin}, "Accept": {"application/json"}, "Content-Type": {"application/json"}}
	}

	t.Run("happy path upserts, verifies, and replaces with op://", func(t *testing.T) {
		fake := &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}}
		e, saved, rs := newOnePasswordSavedEnv(t, map[string]string{
			"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
			"HUNTDECK_POJIA_KEY":       localSecret,
		}, func(d *Deps) { d.OnePassword = fake })
		c := e.client()

		res, body := doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/export-group", `{"group":"pojia","vault_id":"v1"}`, jsonH(e.srv.URL))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, `"bound": 1`) {
			t.Fatalf("export-group = %d: %s", res.StatusCode, body)
		}
		if strings.Contains(body, localSecret) {
			t.Errorf("export-group leaked local secret: %s", body)
		}
		cfg, err := saved.Config(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !onepassword.IsReference(cfg.PojiaKey.Reveal()) {
			t.Errorf("expected HUNTDECK_POJIA_KEY replaced with op://, got %q", cfg.PojiaKey.Reveal())
		}
		rs.mu.Lock()
		asked := len(rs.asked)
		rs.mu.Unlock()
		if asked != 1 {
			t.Errorf("expected restart scheduled, got %d", asked)
		}
	})

	t.Run("write denied returns 403 and preserves local value", func(t *testing.T) {
		fake := &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}, writeDenied: true}
		e, saved, _ := newOnePasswordSavedEnv(t, map[string]string{
			"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
			"HUNTDECK_POJIA_KEY":       localSecret,
		}, func(d *Deps) { d.OnePassword = fake })
		c := e.client()

		res, body := doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/export-group", `{"group":"pojia","vault_id":"v1"}`, jsonH(e.srv.URL))
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("export-group write denied = %d: %s", res.StatusCode, body)
		}
		cfg, err := saved.Config(context.Background())
		if err != nil || cfg.PojiaKey.Reveal() != localSecret {
			t.Errorf("expected local secret preserved after 403, got %q (err=%v)", cfg.PojiaKey.Reveal(), err)
		}
	})

	t.Run("verify failure keeps local secret", func(t *testing.T) {
		fake := &fakeOnePasswordClient{
			vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}},
			resolveErrs: map[string]error{
				"op://v1/created-1/huntdeck_pojia_key": errors.New("verify failed"),
			},
		}
		e, saved, _ := newOnePasswordSavedEnv(t, map[string]string{
			"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
			"HUNTDECK_POJIA_KEY":       localSecret,
		}, func(d *Deps) { d.OnePassword = fake })
		c := e.client()

		res, body := doJSONWithHeaders(t, c, "POST", e.srv.URL+"/settings/1password/export-group", `{"group":"pojia","vault_id":"v1"}`, jsonH(e.srv.URL))
		if res.StatusCode != http.StatusBadGateway {
			t.Fatalf("export-group verify fail = %d: %s", res.StatusCode, body)
		}
		cfg, err := saved.Config(context.Background())
		if err != nil || cfg.PojiaKey.Reveal() != localSecret {
			t.Errorf("expected local secret preserved after verify failure, got %q (err=%v)", cfg.PojiaKey.Reveal(), err)
		}
	})
}

func TestSaveProgramCredToOnePasswordAndReadOnly(t *testing.T) {
	fake := &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}}
	e, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
	}, func(d *Deps) {
		d.OnePassword = fake
		d.TestCredentials = &stubKeeper{}
	})
	c := e.client()
	jsonH := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}, "Content-Type": {"application/json"}}

	// First call creates item.
	res, body := doJSONWithHeaders(t, c, "POST", e.srv.URL+"/programs/fake/acme/credentials/1password", `{"scope_id":"101","vault_id":"v1"}`, jsonH)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"created": true`) {
		t.Fatalf("first save cred = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, "pw-1") || strings.Contains(body, "hunter@example.com") {
		t.Errorf("save cred leaked credential values: %s", body)
	}
	// Second call updates existing item idempotently.
	res, body = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/programs/fake/acme/credentials/1password", `{"scope_id":"101","vault_id":"v1"}`, jsonH)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"created": false`) {
		t.Fatalf("second save cred = %d: %s", res.StatusCode, body)
	}
	// Write denied returns 403.
	fake.writeDenied = true
	res, _ = doJSONWithHeaders(t, c, "POST", e.srv.URL+"/programs/fake/acme/credentials/1password", `{"scope_id":"101","vault_id":"v1"}`, jsonH)
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("write denied save cred = %d, want 403", res.StatusCode)
	}

	// Credentials tab renders Save to 1Password button.
	res, body = e.do(c, "GET", "/programs/fake/acme?tab=credentials", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `data-op-save-cred`) {
		t.Errorf("credentials tab missing Save to 1Password button")
	}

	// Read-only blocks all new routes.
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	rc := ro.client()
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"POST", "/settings/1password/verify", http.StatusNotFound},
		{"GET", "/settings/1password/discover", http.StatusNotFound},
		{"POST", "/settings/1password/bind-bulk", http.StatusNotFound},
		{"POST", "/settings/1password/export-group", http.StatusNotFound},
		{"POST", "/programs/fake/acme/credentials/1password", http.StatusForbidden},
	} {
		if res, _ := ro.do(rc, tc.method, tc.path, nil, nil); res.StatusCode != tc.want {
			t.Errorf("ReadOnly %s %s = %d, want %d", tc.method, tc.path, res.StatusCode, tc.want)
		}
	}
}

func TestNotificationFormOnePasswordAndBrowserBadge(t *testing.T) {
	// Without 1Password configured, op:// notification channel is rejected.
	plain, _ := newOnePasswordTestEnv(t, map[string]string{})
	pc := plain.client()
	h := http.Header{"Origin": {plain.srv.URL}}
	form := url.Values{
		"kind": {"webhook"}, "name": {"OP Hook"}, "url": {"op://v1/wh/url"},
		"enabled": {"1"}, "instant": {"1"}, "event_scope_added": {"1"},
	}
	if res, body := plain.do(pc, "POST", "/settings/notifications", form, h); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "1Password") {
		t.Fatalf("unconfigured notify op:// = %d: %s", res.StatusCode, body)
	}

	// With 1Password configured, op:// notification channel saves and renders 1Password badge + picker.
	fake := &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}}
	e, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
	}, func(d *Deps) {
		d.OnePassword = fake
		d.Chrome1PasswordExt = true
		d.Browser = &fakeBrowser{}
	})
	c := e.client()
	eh := http.Header{"Origin": {e.srv.URL}}
	res, _ := e.do(c, "POST", "/settings/notifications", form, eh)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("configured notify op:// = %d", res.StatusCode)
	}
	chans, err := e.store.NotifyChannels(context.Background())
	if err != nil || len(chans) != 1 {
		t.Fatalf("NotifyChannels = (%+v, %v)", chans, err)
	}
	res, body := e.do(c, "GET", "/settings/notifications/1", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `op-chip`) || !strings.Contains(body, `data-group="notify-webhook"`) {
		t.Errorf("notification edit page missing 1Password chip or picker")
	}

	// Browser tab displays 1Password extension badge.
	res, body = e.do(c, "GET", "/settings?tab=browser", nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `bwr-op-chip`) || !strings.Contains(body, "1Password extension: on") {
		t.Errorf("browser tab missing 1Password extension: on badge")
	}
}
