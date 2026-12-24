package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestAPIOnePasswordStatusAndVerify(t *testing.T) {
	const (
		fakeToken     = "ops_fake_secret_token_value"
		fakeVault     = "vault-secret-name"
		fakeCredsVlt  = "creds-vault-secret"
		fakeEnvName   = "prod-env-secret-name"
		resolvedValue = "SUPER_SECRET_RESOLVED_API_VALUE"
		localSecret   = "LOCAL_SECRET_NEVER_EXPOSED"
		h1Ref         = "op://vault-secret-name/item-h1/token"
		whRef         = "op://vault-secret-name/item-wh/url"
		brokenRef     = "op://vault-secret-name/item-broken/key"
	)

	fake := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}},
		resolved: map[string]string{
			h1Ref: resolvedValue,
			whRef: "https://notify.example.com/hook",
		},
		resolveErrs: map[string]error{
			brokenRef: errors.New("missing " + resolvedValue + " at " + brokenRef),
		},
	}

	e, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_PROVIDER":        "service_account",
		"HUNTDECK_1PASSWORD_TOKEN":           fakeToken,
		"HUNTDECK_1PASSWORD_VAULT":           fakeVault,
		"HUNTDECK_1PASSWORD_CREDS_VAULT":     fakeCredsVlt,
		"HUNTDECK_1PASSWORD_ENVIRONMENT":     fakeEnvName,
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS": "true",
		"HUNTDECK_CHROME_1PASSWORD_EXT":      "true",
		"H1_USERNAME":                        "fake-h1-user",
		"H1_TOKEN":                           h1Ref,
		"HUNTDECK_POJIA_KEY":                 brokenRef,
		"IH_API_KEY":                         localSecret,
	}, func(d *Deps) {
		d.OnePassword = fake
		d.OnePasswordErrors = map[string]string{
			"pojia": "lookup failed for " + brokenRef + " with " + fakeToken,
		}
	})

	ctx := context.Background()
	if _, err := e.store.SaveNotifyChannel(ctx, store.NotifyChannel{
		Name:    "OP Webhook",
		Kind:    store.NotifyWebhook,
		Enabled: true,
		Instant: true,
		Rules:   notify.DefaultRules().JSON(),
		Config:  (notify.Config{URL: whRef, Secret: "wh-local-secret"}).JSON(),
	}); err != nil {
		t.Fatalf("SaveNotifyChannel: %v", err)
	}

	// Add one non-removed program with held sealed test credentials.
	progs, _, err := e.store.Programs(ctx, store.ProgramFilter{})
	if err != nil || len(progs) == 0 {
		t.Fatalf("Programs: len=%d err=%v", len(progs), err)
	}
	if err := e.store.SaveTestCredentials(ctx, progs[0].ID, []store.TestCredentialRow{
		{ScopeID: "1", Scope: "app.acme.example", Offered: true, Held: true, Sealed: "sealed-fixture"},
	}, e.store.Now()); err != nil {
		t.Fatalf("SaveTestCredentials: %v", err)
	}

	c := e.client()

	// 1. GET /api/v1/status includes metadata-only onepassword summary.
	res, statusBody := e.do(c, http.MethodGet, "/api/v1/status", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status = %d: %s", res.StatusCode, statusBody)
	}
	for _, leak := range []string{fakeToken, fakeVault, fakeCredsVlt, fakeEnvName, resolvedValue, localSecret, "fake-h1-user", "wh-local-secret", h1Ref, whRef, brokenRef} {
		if strings.Contains(statusBody, leak) {
			t.Errorf("/api/v1/status leaked %q", leak)
		}
	}
	var st apiStatusJSON
	if err := json.Unmarshal([]byte(statusBody), &st); err != nil {
		t.Fatal(err)
	}
	if st.OnePassword == nil {
		t.Fatalf("status.onepassword missing: %s", statusBody)
	}
	if !st.OnePassword.Configured || st.OnePassword.Provider != "service_account" || !st.OnePassword.Connected ||
		!st.OnePassword.EnvironmentSet || !st.OnePassword.AutoSyncCreds || !st.OnePassword.BrowserExtension ||
		st.OnePassword.Bindings != 3 || st.OnePassword.LocalSecretGroups != 3 || st.OnePassword.StartupErrors != 1 {
		t.Fatalf("unexpected status.onepassword: %+v", *st.OnePassword)
	}

	// 2. GET /api/v1/1password/status returns full metadata inventory, zero secrets/refs.
	res, opBody := e.do(c, http.MethodGet, "/api/v1/1password/status", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/1password/status = %d: %s", res.StatusCode, opBody)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", res.Header.Get("Cache-Control"))
	}
	for _, leak := range []string{fakeToken, fakeVault, fakeCredsVlt, fakeEnvName, resolvedValue, localSecret, "fake-h1-user", "wh-local-secret", h1Ref, whRef, brokenRef} {
		if strings.Contains(opBody, leak) {
			t.Errorf("/api/v1/1password/status leaked %q", leak)
		}
	}
	var opStatus apiOnePasswordStatusJSON
	if err := json.Unmarshal([]byte(opBody), &opStatus); err != nil {
		t.Fatal(err)
	}
	if !opStatus.Configured || !opStatus.Connected || !opStatus.DefaultVaultSet || !opStatus.CredsVaultSet ||
		!opStatus.EnvironmentSet || !opStatus.AutoSyncCreds || !opStatus.BrowserExtension ||
		opStatus.Bindings != 3 || opStatus.LocalSecretGroups != 3 || opStatus.HeldTestCredPrograms != 1 ||
		len(opStatus.StartupErrors) != 1 || opStatus.StartupErrors[0].Scope != "pojia" {
		t.Fatalf("unexpected /api/v1/1password/status: %+v", opStatus)
	}
	// Validate response against the generated OpenAPI schema.
	var spec struct {
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	_, specBody := e.do(c, http.MethodGet, "/api/v1/openapi.json", nil, nil)
	if err := json.Unmarshal([]byte(specBody), &spec); err != nil {
		t.Fatal(err)
	}
	var parsedStatus any
	if err := json.Unmarshal([]byte(opBody), &parsedStatus); err != nil {
		t.Fatal(err)
	}
	v := schemaCheck{defs: spec.Components.Schemas}
	if problems := v.check(map[string]any{"$ref": "#/components/schemas/OnePasswordStatus"}, parsedStatus, "$"); len(problems) > 0 {
		t.Errorf("OnePasswordStatus schema mismatch: %v", problems)
	}

	// Verify settings (hackerone) and notify channel group classification are "mixed".
	var foundH1, foundNotify bool
	for _, g := range opStatus.Groups {
		if g.Scope == "settings" && g.Group == "hackerone" {
			foundH1 = true
			if g.Storage != "mixed" || g.Bindings != 1 || g.LocalSecrets != 1 {
				t.Errorf("unexpected hackerone group: %+v", g)
			}
		}
		if g.Scope == "notify" && g.Group == "OP Webhook" {
			foundNotify = true
			if g.Storage != "mixed" || g.Bindings != 1 || g.LocalSecrets != 1 {
				t.Errorf("unexpected notify group: %+v", g)
			}
		}
	}
	if !foundH1 {
		t.Errorf("missing hackerone group in %+v", opStatus.Groups)
	}
	if !foundNotify {
		t.Errorf("missing notify group in %+v", opStatus.Groups)
	}

	// 3. POST /api/v1/1password/verify resolves all op:// refs with zero secret/ref leakage.
	h := http.Header{"Origin": {e.srv.URL}, "Accept": {"application/json"}}
	res, verifyBody := e.do(c, http.MethodPost, "/api/v1/1password/verify", url.Values{}, h)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/1password/verify = %d: %s", res.StatusCode, verifyBody)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("verify Cache-Control = %q, want no-store", res.Header.Get("Cache-Control"))
	}
	for _, leak := range []string{fakeToken, fakeVault, fakeCredsVlt, fakeEnvName, resolvedValue, localSecret, "wh-local-secret", h1Ref, whRef, brokenRef} {
		if strings.Contains(verifyBody, leak) {
			t.Errorf("/api/v1/1password/verify leaked %q", leak)
		}
	}
	var vr apiOnePasswordVerifyJSON
	if err := json.Unmarshal([]byte(verifyBody), &vr); err != nil {
		t.Fatal(err)
	}
	if vr.OK || vr.Total != 3 || vr.Passed != 2 || vr.Failed != 1 {
		t.Fatalf("unexpected verify response: %+v", vr)
	}
	var parsedVerify any
	if err := json.Unmarshal([]byte(verifyBody), &parsedVerify); err != nil {
		t.Fatal(err)
	}
	if problems := v.check(map[string]any{"$ref": "#/components/schemas/OnePasswordVerify"}, parsedVerify, "$"); len(problems) > 0 {
		t.Errorf("OnePasswordVerify schema mismatch: %v", problems)
	}
}

func TestAPIOnePasswordVerifyErrors(t *testing.T) {
	// Unconfigured -> 400.
	unconf, _ := newOnePasswordTestEnv(t, nil)
	h := http.Header{"Origin": {unconf.srv.URL}, "Accept": {"application/json"}}
	res, body := unconf.do(unconf.client(), http.MethodPost, "/api/v1/1password/verify", url.Values{}, h)
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unconfigured verify = %d: %s", res.StatusCode, body)
	}

	// Client connect failure -> 502.
	failEnv, _ := newOnePasswordTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token",
		"IH_API_KEY":               "op://v1/i1/key",
	}, func(d *Deps) {
		d.OnePasswordFactory = func(context.Context, config.OnePassword) (onepassword.Client, error) {
			return nil, errors.New("401 unauthorized ops_fake_token")
		}
	})
	h2 := http.Header{"Origin": {failEnv.srv.URL}, "Accept": {"application/json"}}
	res, body = failEnv.do(failEnv.client(), http.MethodPost, "/api/v1/1password/verify", url.Values{}, h2)
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("failed client verify = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, "ops_fake_token") {
		t.Errorf("502 error leaked token: %s", body)
	}
}

func TestAPIOnePasswordOmittedWhenUnconfigured(t *testing.T) {
	e := newTestEnv(t)
	res, body := e.do(e.client(), http.MethodGet, "/api/v1/status", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, `"onepassword"`) {
		t.Errorf("expected onepassword omitted when unconfigured, got: %s", body)
	}
}
