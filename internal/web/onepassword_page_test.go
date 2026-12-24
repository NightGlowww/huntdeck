package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/db/dbtest"
	"github.com/mdpsec/huntdeck/internal/i18n"
	"github.com/mdpsec/huntdeck/internal/logging"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

type fakeOnePasswordEnvClient struct {
	*fakeOnePasswordClient
	envs        []onepassword.Environment
	envSecrets  map[string][]onepassword.EnvironmentSecret
	envErr      error
	envDenied   bool
	envReveal   []bool
	upsertedEnv []struct {
		env       string
		name      string
		value     string
		concealed bool
	}
}

func (f *fakeOnePasswordEnvClient) ListEnvironments(context.Context) ([]onepassword.Environment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.envErr != nil {
		return nil, f.envErr
	}
	return f.envs, nil
}

func (f *fakeOnePasswordEnvClient) ListEnvironmentSecrets(_ context.Context, envNameOrID string, reveal bool) ([]onepassword.EnvironmentSecret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.envReveal = append(f.envReveal, reveal)
	if f.envErr != nil {
		return nil, f.envErr
	}
	return f.envSecrets[envNameOrID], nil
}

func (f *fakeOnePasswordEnvClient) UpsertEnvironmentSecret(_ context.Context, envNameOrID, name, value string, concealed bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.envDenied {
		return onepassword.ErrWriteDenied
	}
	if f.envErr != nil {
		return f.envErr
	}
	f.upsertedEnv = append(f.upsertedEnv, struct {
		env       string
		name      string
		value     string
		concealed bool
	}{env: envNameOrID, name: name, value: value, concealed: concealed})
	if f.envSecrets == nil {
		f.envSecrets = map[string][]onepassword.EnvironmentSecret{}
	}
	list := f.envSecrets[envNameOrID]
	replaced := false
	for i := range list {
		if list[i].Name == name {
			list[i].Value = value
			list[i].Concealed = concealed
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, onepassword.EnvironmentSecret{Name: name, Value: value, Concealed: concealed})
	}
	f.envSecrets[envNameOrID] = list
	return nil
}

type hubTestEnv struct {
	srv     *httptest.Server
	server  *server
	store   *store.Store
	saved   *overrides.Saved
	restart *fakeRestarter
}

func newHubTestEnv(t *testing.T, env map[string]string, with ...func(*Deps)) *hubTestEnv {
	t.Helper()
	dir := t.TempDir()
	ctx := context.Background()
	tmpl, err := envTemplate()
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "test.db")
	if err := dbtest.CopyFile(tmpl, dbPath); err != nil {
		t.Fatal(err)
	}
	database, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	st := store.New(database, time.Now)
	src := config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	saved := overrides.New(st, dir, src)
	if err := saved.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	rs := &fakeRestarter{}
	d := Deps{
		Store:    st,
		Accounts: saved,
		Restart:  rs,
		Log:      logging.New(io.Discard, slog.LevelError, "text"),
		Version:  "test",
	}
	for _, fn := range with {
		fn(&d)
	}
	if d.ReadOnly {
		d.Accounts, d.Restart, d.TestCredentials = nil, nil, nil
	}
	messages, err := i18n.Load()
	if err != nil {
		t.Fatal(err)
	}
	assets, err := loadStatic()
	if err != nil {
		t.Fatal(err)
	}
	s := &server{Deps: d, scanCache: newScanMetaCache(), messages: messages}
	pages, err := loadTemplates(s.shownZone, assets.Version, d.ReadOnly, readOnlyLinks{}, "", s.languages(), messages)
	if err != nil {
		t.Fatal(err)
	}
	s.pages = pages

	mux := http.NewServeMux()
	mux.HandleFunc("GET /1password", s.onePasswordPage)
	mux.HandleFunc("POST /settings/accounts", s.saveAccounts)
	mux.HandleFunc("POST /settings/1password/test", s.onePasswordTest)
	mux.HandleFunc("POST /settings/1password/sync", s.onePasswordSync)
	mux.HandleFunc("GET /settings/1password/environments", s.onePasswordEnvironments)
	mux.HandleFunc("GET /settings/1password/env-preview", s.onePasswordEnvPreview)
	mux.HandleFunc("POST /settings/1password/env-export", s.onePasswordEnvExport)
	mux.HandleFunc("POST /settings/1password/sync-creds", s.onePasswordSyncCreds)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &hubTestEnv{srv: srv, server: s, store: st, saved: saved, restart: rs}
}

func seedHeldProgram(t *testing.T, st *store.Store, pf, handle, name string) {
	t.Helper()
	ctx := context.Background()
	var progID int64
	err := st.Write(ctx, func(tx *store.Tx) error {
		var err error
		progID, err = tx.UpsertProgram(ctx, pf, platform.Program{
			Handle: handle,
			Name:   name,
			URL:    "https://example.com/" + handle,
			State:  "open",
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTestCredentials(ctx, progID, []store.TestCredentialRow{{
		ScopeID: "101",
		Scope:   "https://app.example.com",
		Offered: true,
		Held:    true,
		Sealed:  "sealed-placeholder",
	}}, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

func TestOnePasswordHubPageStates(t *testing.T) {
	// 1. Unconfigured state shows guide open and zero op:// refs.
	h1 := newHubTestEnv(t, map[string]string{})
	res, body := doJSONWithHeaders(t, h1.srv.Client(), "GET", h1.srv.URL+"/1password", "", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /1password unconfigured = %d", res.StatusCode)
	}
	for _, want := range []string{"1Password Hub", "4-Step Service Account Setup Guide", "Not configured", "Secret inventory matrix", "Passkey &amp; Login Browser Extension", "HUNTDECK_1PASSWORD_ENVIRONMENT", "HUNTDECK_1PASSWORD_CREDS_VAULT", "HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS"} {
		if !strings.Contains(body, want) {
			t.Errorf("unconfigured /1password missing %q", want)
		}
	}

	// 2. Configured state with op:// binding, local secret, startup error, notification channel, and held creds.
	const (
		opTok    = "ops_hub_secret_never_leak_001"
		localKey = "LOCAL_POJIA_SECRET_NEVER_LEAK_002"
	)
	h2 := newHubTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN":           opTok,
		"HUNTDECK_1PASSWORD_ENVIRONMENT":     "HuntDeck Prod",
		"HUNTDECK_1PASSWORD_CREDS_VAULT":     "Test Accounts",
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS": "true",
		"H1_USERNAME":                        "fake-user",
		"H1_TOKEN":                           "op://v1/i1/token",
		"HUNTDECK_POJIA_KEY":                 localKey,
	}, func(d *Deps) {
		d.Chrome1PasswordExt = true
		d.OnePassword = &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}}
		d.OnePasswordErrors = map[string]string{"hackerone": "startup lookup failed"}
	})
	seedHeldProgram(t, h2.store, "fake", "acme", "Acme Corp")
	if _, err := h2.store.SaveNotifyChannel(context.Background(), store.NotifyChannel{
		Name: "OP Discord", Kind: store.NotifyDiscord, Enabled: true, Instant: true,
		Rules: notify.DefaultRules().JSON(), Config: (notify.Config{URL: "op://v1/d1/url"}).JSON(),
	}); err != nil {
		t.Fatal(err)
	}
	res, body = doJSONWithHeaders(t, h2.srv.Client(), "GET", h2.srv.URL+"/1password", "", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /1password configured = %d", res.StatusCode)
	}
	for _, want := range []string{"HuntDeck Prod", "startup lookup failed", "OP Discord", "Mixed", "Move to 1Password", "Enabled"} {
		if !strings.Contains(body, want) {
			t.Errorf("configured /1password missing %q", want)
		}
	}
	for _, secret := range []string{opTok, localKey} {
		if strings.Contains(body, secret) {
			t.Errorf("/1password leaked secret %q", secret)
		}
	}

	// 3. Read-only returns 404.
	ro := newHubTestEnv(t, map[string]string{}, func(d *Deps) { d.ReadOnly = true })
	res, _ = doJSONWithHeaders(t, ro.srv.Client(), "GET", ro.srv.URL+"/1password", "", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("ReadOnly GET /1password = %d, want 404", res.StatusCode)
	}

	// 4. Saving onepassword form with next=/1password redirects back to /1password.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{
		"group":                          {"onepassword"},
		"next":                           {"/1password"},
		"HUNTDECK_1PASSWORD_PROVIDER":    {"service_account"},
		"HUNTDECK_1PASSWORD_ENVIRONMENT": {"Staging Env"},
	}
	req, err := http.NewRequestWithContext(context.Background(), "POST", h1.srv.URL+"/settings/accounts", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/1password?msg=accounts-saved" {
		t.Errorf("POST /settings/accounts next=/1password = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}
}

func TestOnePasswordEnvironmentsEndpoints(t *testing.T) {
	const (
		envSecret  = "ENV_SECRET_VALUE_NEVER_LEAK_XYZ"
		localToken = "LOCAL_IH_KEY_NEVER_LEAK_ABC"
	)
	fakeEnv := &fakeOnePasswordEnvClient{
		fakeOnePasswordClient: &fakeOnePasswordClient{vaults: []onepassword.Vault{{ID: "v1", Title: "HuntDeck"}}},
		envs: []onepassword.Environment{
			{ID: "env-1", Name: "HuntDeck Prod", ContentVersion: 3, UpdatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		},
		envSecrets: map[string][]onepassword.EnvironmentSecret{
			"HuntDeck Prod": {
				{Name: "H1_TOKEN", Value: envSecret, Concealed: true},
				{Name: "IH_API_KEY", Value: envSecret, Concealed: true},
				{Name: "UNRELATED_VAR", Value: envSecret, Concealed: false},
			},
		},
	}
	h := newHubTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN":       "ops_fake_token",
		"HUNTDECK_1PASSWORD_ENVIRONMENT": "HuntDeck Prod",
		"IH_API_KEY":                     localToken,
		"HUNTDECK_POJIA_KEY":             "op://v1/i1/key",
	}, func(d *Deps) {
		d.OnePassword = fakeEnv
	})

	// List environments.
	res, body := doJSONWithHeaders(t, h.srv.Client(), "GET", h.srv.URL+"/settings/1password/environments", "", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, `"HuntDeck Prod"`) {
		t.Fatalf("GET environments = %d: %s", res.StatusCode, body)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("environments Cache-Control = %q, want no-store", res.Header.Get("Cache-Control"))
	}

	// Preview enforces reveal=false and zero secret leakage.
	res, body = doJSONWithHeaders(t, h.srv.Client(), "GET", h.srv.URL+"/settings/1password/env-preview?environment=HuntDeck+Prod", "", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET env-preview = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, envSecret) || strings.Contains(body, localToken) {
		t.Errorf("env-preview leaked secret: %s", body)
	}
	fakeEnv.mu.Lock()
	reveals := append([]bool(nil), fakeEnv.envReveal...)
	fakeEnv.mu.Unlock()
	if len(reveals) != 1 || reveals[0] {
		t.Fatalf("env-preview reveal flags = %v, want [false]", reveals)
	}
	var prev onePasswordEnvPreviewResponse
	if err := json.Unmarshal([]byte(body), &prev); err != nil {
		t.Fatal(err)
	}
	if prev.Total != 3 || prev.Recognized != 2 {
		t.Fatalf("env-preview counts = %+v, want total=3 recognized=2", prev)
	}
	if !prev.Keys[1].OverriddenLocally || prev.Keys[2].Recognized {
		t.Fatalf("env-preview key flags unexpected: %+v", prev.Keys)
	}

	// Export denied -> 403 and preserves local value.
	fakeEnv.envDenied = true
	res, body = doJSONWithHeaders(t, h.srv.Client(), "POST", h.srv.URL+"/settings/1password/env-export", `{"environment":"HuntDeck Prod","clear_local":true}`, http.Header{"Content-Type": {"application/json"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("env-export denied = %d: %s", res.StatusCode, body)
	}
	if cfg, err := h.saved.Config(context.Background()); err != nil || cfg.IssueHunt.APIKey.Reveal() != localToken {
		t.Fatalf("expected local secret preserved after 403, got %q (err=%v)", cfg.IssueHunt.APIKey.Reveal(), err)
	}

	// Export happy path pushes only eligible non-op:// fields, verifies with reveal=false, and clears local copy.
	fakeEnv.envDenied = false
	res, body = doJSONWithHeaders(t, h.srv.Client(), "POST", h.srv.URL+"/settings/1password/env-export", `{"environment":"HuntDeck Prod","clear_local":true}`, http.Header{"Content-Type": {"application/json"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("env-export = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, localToken) || strings.Contains(body, envSecret) {
		t.Errorf("env-export leaked secret: %s", body)
	}
	fakeEnv.mu.Lock()
	pushed := len(fakeEnv.upsertedEnv)
	pushedName := ""
	if pushed > 0 {
		pushedName = fakeEnv.upsertedEnv[0].name
	}
	fakeEnv.mu.Unlock()
	if pushed != 1 || pushedName != "IH_API_KEY" {
		t.Fatalf("env-export pushed = %d (%q), want 1 (IH_API_KEY)", pushed, pushedName)
	}
	if cfg, err := h.saved.Config(context.Background()); err != nil || cfg.IssueHunt.APIKey.Reveal() != "" {
		t.Fatalf("expected IH_API_KEY cleared locally after clear_local=true, got %q (err=%v)", cfg.IssueHunt.APIKey.Reveal(), err)
	}
}

func TestOnePasswordSyncCredsEndpoint(t *testing.T) {
	fake := &fakeOnePasswordClient{
		vaults: []onepassword.Vault{
			{ID: "v-default", Title: "Default Vault"},
			{ID: "v-creds", Title: "Test Accounts"},
		},
	}
	h := newHubTestEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN":       "ops_fake_token",
		"HUNTDECK_1PASSWORD_VAULT":       "Default Vault",
		"HUNTDECK_1PASSWORD_CREDS_VAULT": "Test Accounts",
	}, func(d *Deps) {
		d.OnePassword = fake
		d.TestCredentials = &stubKeeper{}
	})
	seedHeldProgram(t, h.store, "fake", "acme", "Acme Corp")

	// First run creates item in creds vault (preferred over default vault).
	res, body := doJSONWithHeaders(t, h.srv.Client(), "POST", h.srv.URL+"/settings/1password/sync-creds", `{}`, http.Header{"Content-Type": {"application/json"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sync-creds #1 = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, "pw-1") || strings.Contains(body, "hunter@example.com") {
		t.Errorf("sync-creds leaked credentials: %s", body)
	}
	var resp onePasswordSyncCredsResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.VaultID != "v-creds" || resp.Total != 1 || resp.Created != 1 || resp.Updated != 0 {
		t.Fatalf("unexpected sync-creds #1 resp: %+v", resp)
	}

	// Second run updates idempotently.
	res, body = doJSONWithHeaders(t, h.srv.Client(), "POST", h.srv.URL+"/settings/1password/sync-creds", `{"platform":"fake","handle":"acme"}`, http.Header{"Content-Type": {"application/json"}})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("sync-creds #2 = %d: %s", res.StatusCode, body)
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Total != 1 || resp.Created != 0 || resp.Updated != 1 {
		t.Fatalf("unexpected sync-creds #2 resp: %+v", resp)
	}

	// Write denied returns 403.
	fake.writeDenied = true
	res, body = doJSONWithHeaders(t, h.srv.Client(), "POST", h.srv.URL+"/settings/1password/sync-creds", `{}`, http.Header{"Content-Type": {"application/json"}})
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("sync-creds write denied = %d: %s", res.StatusCode, body)
	}
	if strings.Contains(body, "pw-1") {
		t.Errorf("sync-creds 403 leaked secret: %s", body)
	}

	// Env-only error check for completeness.
	envErrClient := &fakeOnePasswordEnvClient{
		fakeOnePasswordClient: &fakeOnePasswordClient{err: errors.New("no vault access")},
		envErr:                onepassword.ErrEnvironmentsUnsupported,
	}
	he := newHubTestEnv(t, map[string]string{"HUNTDECK_1PASSWORD_TOKEN": "ops_fake_token"}, func(d *Deps) {
		d.OnePassword = envErrClient
	})
	res, _ = doJSONWithHeaders(t, he.srv.Client(), "GET", he.srv.URL+"/settings/1password/environments", "", nil)
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("unsupported environments = %d, want 400", res.StatusCode)
	}
}
