package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/platform/hackerone"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/testcreds"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

type fakeOnePasswordClient struct {
	mu     sync.Mutex
	refs   map[string]string
	errs   map[string]error
	calls  []string
	vaults []onepassword.Vault
	closed bool
}

func (f *fakeOnePasswordClient) ListVaults(context.Context) ([]onepassword.Vault, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.vaults, nil
}

func (f *fakeOnePasswordClient) ListItems(context.Context, string) ([]onepassword.ItemSummary, error) {
	return nil, nil
}

func (f *fakeOnePasswordClient) GetItem(context.Context, string, string) (onepassword.Item, error) {
	return onepassword.Item{}, errors.New("not implemented")
}

func (f *fakeOnePasswordClient) Resolve(_ context.Context, ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ref)
	if err, ok := f.errs[ref]; ok {
		return "", err
	}
	if val, ok := f.refs[ref]; ok {
		return val, nil
	}
	return "", fmt.Errorf("reference not found: %s", ref)
}

func (f *fakeOnePasswordClient) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func TestResolveOnePasswordPlatformsSuccess(t *testing.T) {
	orig := config.Config{
		DataDir: t.TempDir(),
		OnePassword: config.OnePassword{
			Provider: onepassword.ProviderServiceAccount,
			Token:    "ops_fake_token_value",
		},
		HackerOne: config.HackerOne{
			Username:      "op://v1/h1/username",
			Token:         "op://v1/h1/token",
			Email:         "op://v1/h1/email",
			Password:      "op://v1/h1/password",
			TOTPSecret:    "op://v1/h1/totp",
			FullInterval:  time.Hour,
			QuickInterval: 10 * time.Minute,
			RatePerSecond: 1,
			Concurrency:   1,
		},
		Bugcrowd: config.Bugcrowd{
			Email:         "op://v1/bc/email",
			Password:      "op://v1/bc/password",
			TOTPSecret:    "op://v1/bc/totp",
			Session:       "op://v1/bc/session",
			FullInterval:  time.Hour,
			QuickInterval: 10 * time.Minute,
			RatePerSecond: 1,
			Concurrency:   1,
		},
		Intigriti: config.Intigriti{
			Token:         "op://v1/it/token",
			Email:         "op://v1/it/email",
			Password:      "op://v1/it/password",
			TOTPSecret:    "op://v1/it/totp",
			FullInterval:  time.Hour,
			QuickInterval: 10 * time.Minute,
			RatePerSecond: 1,
			Concurrency:   1,
		},
		YesWeHack: config.YesWeHack{
			Email:      "op://v1/ywh/email",
			Password:   "op://v1/ywh/password",
			TOTPSecret: "op://v1/ywh/totp",
			Token:      "op://v1/ywh/token",
		},
		VulBox: config.VulBox{
			Account:    "op://v1/vb/account",
			Password:   "op://v1/vb/password",
			TOTPSecret: "op://v1/vb/totp",
			Session:    "op://v1/vb/session",
		},
		IssueHunt: config.IssueHunt{
			APIKey: "op://v1/ih/apikey",
		},
		GObugfree: config.GObugfree{
			Email:      "op://v1/gbf/email",
			Password:   "op://v1/gbf/password",
			TOTPSecret: "op://v1/gbf/totp",
			Token:      "op://v1/gbf/token",
		},
		Inspectiv: config.Inspectiv{
			Email:    "op://v1/ins/email",
			Password: "op://v1/ins/password",
			Token:    "op://v1/ins/token",
		},
		CyberBay: config.CyberBay{
			Email:      "op://v1/cb/email",
			Password:   "op://v1/cb/password",
			TOTPSecret: "op://v1/cb/totp",
			Token:      "op://v1/cb/token",
		},
	}

	fake := &fakeOnePasswordClient{
		refs: map[string]string{
			"op://v1/h1/username":  "h1-user",
			"op://v1/h1/token":     "h1-token",
			"op://v1/h1/email":     "h1@example.com",
			"op://v1/h1/password":  "h1-pass",
			"op://v1/h1/totp":      "JBSWY3DPEHPK3PXP",
			"op://v1/bc/email":     "bc@example.com",
			"op://v1/bc/password":  "bc-pass",
			"op://v1/bc/totp":      "JBSWY3DPEHPK3PXQ",
			"op://v1/bc/session":   "bc-sess",
			"op://v1/it/token":     "it-token",
			"op://v1/it/email":     "it@example.com",
			"op://v1/it/password":  "it-pass",
			"op://v1/it/totp":      "JBSWY3DPEHPK3PXR",
			"op://v1/ywh/email":    "ywh@example.com",
			"op://v1/ywh/password": "ywh-pass",
			"op://v1/ywh/totp":     "JBSWY3DPEHPK3PXS",
			"op://v1/ywh/token":    "ywh-token",
			"op://v1/vb/account":   "vb-account",
			"op://v1/vb/password":  "vb-pass",
			"op://v1/vb/totp":      "JBSWY3DPEHPK3PXT",
			"op://v1/vb/session":   "vb-sess",
			"op://v1/ih/apikey":    "ih-key",
			"op://v1/gbf/email":    "gbf@example.com",
			"op://v1/gbf/password": "gbf-pass",
			"op://v1/gbf/totp":     "JBSWY3DPEHPK3PXU",
			"op://v1/gbf/token":    "gbf-token",
			"op://v1/ins/email":    "ins@example.com",
			"op://v1/ins/password": "ins-pass",
			"op://v1/ins/token":    "ins-token",
			"op://v1/cb/email":     "cb@example.com",
			"op://v1/cb/password":  "cb-pass",
			"op://v1/cb/totp":      "JBSWY3DPEHPK3PXV",
			"op://v1/cb/token":     "cb-token",
		},
	}

	got, opErrors := resolveOnePasswordPlatforms(context.Background(), fake, orig, slog.New(slog.DiscardHandler))
	if len(opErrors) != 0 {
		t.Fatalf("unexpected opErrors: %v", opErrors)
	}

	// Original config must remain untouched with its op:// references.
	if orig.HackerOne.Username != "op://v1/h1/username" || orig.HackerOne.Token.Reveal() != "op://v1/h1/token" {
		t.Fatalf("original HackerOne config was mutated: %+v", orig.HackerOne)
	}
	if orig.IssueHunt.APIKey.Reveal() != "op://v1/ih/apikey" {
		t.Fatalf("original IssueHunt config was mutated: %+v", orig.IssueHunt)
	}

	// Returned copy must carry resolved values across all 9 platforms.
	checks := []struct {
		name string
		got  string
		want string
	}{
		{"h1.Username", got.HackerOne.Username, "h1-user"},
		{"h1.Token", got.HackerOne.Token.Reveal(), "h1-token"},
		{"h1.Email", got.HackerOne.Email, "h1@example.com"},
		{"h1.Password", got.HackerOne.Password.Reveal(), "h1-pass"},
		{"h1.TOTPSecret", got.HackerOne.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXP"},
		{"bc.Email", got.Bugcrowd.Email, "bc@example.com"},
		{"bc.Password", got.Bugcrowd.Password.Reveal(), "bc-pass"},
		{"bc.TOTPSecret", got.Bugcrowd.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXQ"},
		{"bc.Session", got.Bugcrowd.Session.Reveal(), "bc-sess"},
		{"it.Token", got.Intigriti.Token.Reveal(), "it-token"},
		{"it.Email", got.Intigriti.Email, "it@example.com"},
		{"it.Password", got.Intigriti.Password.Reveal(), "it-pass"},
		{"it.TOTPSecret", got.Intigriti.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXR"},
		{"ywh.Email", got.YesWeHack.Email, "ywh@example.com"},
		{"ywh.Password", got.YesWeHack.Password.Reveal(), "ywh-pass"},
		{"ywh.TOTPSecret", got.YesWeHack.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXS"},
		{"ywh.Token", got.YesWeHack.Token.Reveal(), "ywh-token"},
		{"vb.Account", got.VulBox.Account, "vb-account"},
		{"vb.Password", got.VulBox.Password.Reveal(), "vb-pass"},
		{"vb.TOTPSecret", got.VulBox.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXT"},
		{"vb.Session", got.VulBox.Session.Reveal(), "vb-sess"},
		{"ih.APIKey", got.IssueHunt.APIKey.Reveal(), "ih-key"},
		{"gbf.Email", got.GObugfree.Email, "gbf@example.com"},
		{"gbf.Password", got.GObugfree.Password.Reveal(), "gbf-pass"},
		{"gbf.TOTPSecret", got.GObugfree.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXU"},
		{"gbf.Token", got.GObugfree.Token.Reveal(), "gbf-token"},
		{"ins.Email", got.Inspectiv.Email, "ins@example.com"},
		{"ins.Password", got.Inspectiv.Password.Reveal(), "ins-pass"},
		{"ins.Token", got.Inspectiv.Token.Reveal(), "ins-token"},
		{"cb.Email", got.CyberBay.Email, "cb@example.com"},
		{"cb.Password", got.CyberBay.Password.Reveal(), "cb-pass"},
		{"cb.TOTPSecret", got.CyberBay.TOTPSecret.Reveal(), "JBSWY3DPEHPK3PXV"},
		{"cb.Token", got.CyberBay.Token.Reveal(), "cb-token"},
	}
	for _, tc := range checks {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestResolveOnePasswordPlatformsFailureIsolation(t *testing.T) {
	cfg := config.Config{
		DataDir: t.TempDir(),
		OnePassword: config.OnePassword{
			Provider: onepassword.ProviderServiceAccount,
			Token:    "ops_super_secret_token",
		},
		HackerOne: config.HackerOne{
			Username:      "op://vault/h1/user",
			Token:         "op://vault/h1/token",
			FullInterval:  time.Hour,
			QuickInterval: 10 * time.Minute,
			RatePerSecond: 1,
			Concurrency:   1,
		},
		Bugcrowd: config.Bugcrowd{
			Email:         "hunter@example.com",
			Password:      "op://vault/bc/password",
			TOTPSecret:    "direct-totp-secret",
			PublicOnly:    true,
			FullInterval:  time.Hour,
			QuickInterval: 10 * time.Minute,
			RatePerSecond: 1,
			Concurrency:   1,
		},
	}

	fake := &fakeOnePasswordClient{
		refs: map[string]string{
			"op://vault/h1/user":  "h1-user",
			"op://vault/h1/token": "h1-token",
		},
		errs: map[string]error{
			"op://vault/bc/password": errors.New("item denied for op://vault/bc/password with token ops_super_secret_token"),
		},
	}

	runtimeCfg, opErrors := resolveOnePasswordPlatforms(context.Background(), fake, cfg, slog.New(slog.DiscardHandler))
	msg, failed := opErrors["bugcrowd"]
	if !failed || msg == "" {
		t.Fatalf("expected bugcrowd error in opErrors, got %v", opErrors)
	}
	if strings.Contains(msg, "ops_super_secret_token") || strings.Contains(msg, "op://vault/bc/password") {
		t.Fatalf("error message leaked sensitive material: %q", msg)
	}
	if _, h1Failed := opErrors["hackerone"]; h1Failed {
		t.Fatalf("hackerone should not have failed: %v", opErrors)
	}

	// Bugcrowd must be completely cleared (no literal op:// and disabled).
	if runtimeCfg.Bugcrowd.Enabled() {
		t.Fatalf("bugcrowd must be disabled after resolution failure: %+v", runtimeCfg.Bugcrowd)
	}
	if runtimeCfg.Bugcrowd.Email != "" || runtimeCfg.Bugcrowd.Password != "" || runtimeCfg.Bugcrowd.TOTPSecret != "" || runtimeCfg.Bugcrowd.Session != "" {
		t.Fatalf("bugcrowd paired credentials were not cleared: %+v", runtimeCfg.Bugcrowd)
	}

	// Original cfg remains untouched.
	if cfg.Bugcrowd.Password.Reveal() != "op://vault/bc/password" || cfg.HackerOne.Username != "op://vault/h1/user" {
		t.Fatalf("original cfg was mutated")
	}

	// HackerOne still resolves cleanly and builds via buildPlatforms.
	host := weblogin.NewHost(weblogin.Chrome{Profile: t.TempDir()})
	ps, err := buildPlatforms(runtimeCfg, host, loginSources(cfg, fake))
	if err != nil {
		t.Fatalf("buildPlatforms: %v", err)
	}
	if len(ps) != 1 || ps[0].Name() != hackerone.Name {
		t.Fatalf("built platforms = %v, want only [%s]", ps, hackerone.Name)
	}
}

func TestResolveOnePasswordPlatformsNilClient(t *testing.T) {
	cfg := config.Config{
		DataDir: t.TempDir(),
		HackerOne: config.HackerOne{
			Username:      "direct-user",
			Token:         "direct-token",
			FullInterval:  time.Hour,
			QuickInterval: 10 * time.Minute,
			RatePerSecond: 1,
			Concurrency:   1,
		},
		Intigriti: config.Intigriti{
			Token: "op://vault/it/token",
		},
	}

	runtimeCfg, opErrors := resolveOnePasswordPlatforms(context.Background(), nil, cfg, slog.New(slog.DiscardHandler))
	if opErrors["intigriti"] == "" {
		t.Fatalf("expected intigriti error when client is nil, got %v", opErrors)
	}
	if runtimeCfg.Intigriti.Enabled() || runtimeCfg.Intigriti.Token != "" {
		t.Fatalf("intigriti should be disabled when client is nil: %+v", runtimeCfg.Intigriti)
	}
	if !runtimeCfg.HackerOne.Enabled() || runtimeCfg.HackerOne.Username != "direct-user" {
		t.Fatalf("direct hackerone credentials should remain intact: %+v", runtimeCfg.HackerOne)
	}
}

func TestResolveOnePasswordPlatformsNoRefsSkipsClient(t *testing.T) {
	cfg := config.Config{
		DataDir: t.TempDir(),
		HackerOne: config.HackerOne{
			Username: "direct-user",
			Token:    "direct-token",
		},
	}
	fake := &fakeOnePasswordClient{}
	got, opErrors := resolveOnePasswordPlatforms(context.Background(), fake, cfg, slog.New(slog.DiscardHandler))
	if len(opErrors) != 0 {
		t.Fatalf("unexpected errors: %v", opErrors)
	}
	if len(fake.calls) != 0 {
		t.Fatalf("expected zero Resolve calls, got %v", fake.calls)
	}
	if got.HackerOne.Username != "direct-user" || got.HackerOne.Token.Reveal() != "direct-token" {
		t.Fatalf("direct config changed: %+v", got.HackerOne)
	}
}

func TestPrepareOnePasswordRuntimeDisabled(t *testing.T) {
	cfg := config.Config{DataDir: t.TempDir()}
	got, client, opErrors := prepareOnePasswordRuntime(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if client != nil || opErrors != nil {
		t.Fatalf("expected nil client and nil errors when disabled, got client=%v errs=%v", client, opErrors)
	}
	if got.DataDir != cfg.DataDir {
		t.Fatalf("cfg changed unexpectedly")
	}

	readOnlyCfg := config.Config{
		DataDir:  t.TempDir(),
		ReadOnly: true,
		OnePassword: config.OnePassword{
			Provider: onepassword.ProviderConnect,
			URL:      "http://127.0.0.1:1",
			Token:    "fake-token",
		},
	}
	_, client, opErrors = prepareOnePasswordRuntime(context.Background(), readOnlyCfg, slog.New(slog.DiscardHandler))
	if client != nil || opErrors != nil {
		t.Fatalf("expected nil client and nil errors when read-only, got client=%v errs=%v", client, opErrors)
	}
}

func TestLoginBrowserPropagates1PasswordExtension(t *testing.T) {
	for _, want := range []bool{false, true} {
		cfg := config.Config{
			DataDir:            t.TempDir(),
			Chrome1PasswordExt: want,
			ChromeHeadless:     true,
			ChromeTimezone:     "UTC",
		}
		host := loginBrowser(cfg, "", slog.New(slog.DiscardHandler))
		if got := host.Chrome().Enable1PasswordExtension; got != want {
			t.Errorf("Enable1PasswordExtension = %v, want %v", got, want)
		}
	}
}

func TestDoctorOnePassword(t *testing.T) {
	t.Run("disabled is silent", func(t *testing.T) {
		called := false
		doctorOnePassword(context.Background(), "", config.Config{},
			func(string, ...any) { called = true },
			func(string, ...any) { called = true })
		if called {
			t.Error("expected silent output when 1Password is disabled")
		}
	})

	t.Run("connected reports vault count", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/vaults" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode([]map[string]string{
				{"id": "v1", "name": "Hunting"},
				{"id": "v2", "name": "Shared"},
			})
		}))
		defer srv.Close()

		cfg := config.Config{
			OnePassword: config.OnePassword{
				Provider: onepassword.ProviderConnect,
				URL:      srv.URL,
				Token:    "fake-connect-token",
			},
		}
		var oks, warns []string
		doctorOnePassword(context.Background(), "", cfg,
			func(f string, a ...any) { oks = append(oks, fmt.Sprintf(f, a...)) },
			func(f string, a ...any) { warns = append(warns, fmt.Sprintf(f, a...)) })
		if len(warns) != 0 || len(oks) != 1 {
			t.Fatalf("got oks=%v warns=%v, want 1 ok and 0 warns", oks, warns)
		}
		if oks[0] != "1Password connected (2 vaults)" {
			t.Fatalf("ok message = %q, want %q", oks[0], "1Password connected (2 vaults)")
		}
	})

	t.Run("failure warns without leaking token", func(t *testing.T) {
		const secretToken = "fake-secret-connect-token-123"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "denied "+secretToken, http.StatusUnauthorized)
		}))
		defer srv.Close()

		cfg := config.Config{
			OnePassword: config.OnePassword{
				Provider: onepassword.ProviderConnect,
				URL:      srv.URL,
				Token:    secretToken,
			},
		}
		var oks, warns []string
		doctorOnePassword(context.Background(), "", cfg,
			func(f string, a ...any) { oks = append(oks, fmt.Sprintf(f, a...)) },
			func(f string, a ...any) { warns = append(warns, fmt.Sprintf(f, a...)) })
		if len(oks) != 0 || len(warns) != 1 {
			t.Fatalf("got oks=%v warns=%v, want 0 oks and 1 warn", oks, warns)
		}
		if !strings.HasPrefix(warns[0], "1Password unreachable: ") {
			t.Fatalf("warn message = %q, want prefix %q", warns[0], "1Password unreachable: ")
		}
		if strings.Contains(warns[0], secretToken) {
			t.Fatalf("warn message leaked token: %q", warns[0])
		}
	})
}

func TestResolveOnePasswordIntegrationsAndFailClosedProxy(t *testing.T) {
	cfg := config.Config{
		HuntMail:  config.HuntMail{URL: "op://v1/hm/url", Key: "op://v1/hm/key"},
		ProxyRef:  "op://v1/net/proxy",
		AIBaseURL: "https://api.example.com/v1",
		AIModel:   "gpt-test",
		AIKey:     "op://v1/ai/key",
		PojiaKey:  "op://v1/pj/key",
		ScanURL:   "http://127.0.0.1:8082",
		ScanKey:   "op://v1/sc/key",
		JevKey:    "op://v1/jv/key",
		JevProxy:  "op://v1/jv/proxy",
	}
	fake := &fakeOnePasswordClient{
		refs: map[string]string{
			"op://v1/hm/url":    "https://mail.example.workers.dev/secretpath",
			"op://v1/hm/key":    "hm-secret-key",
			"op://v1/net/proxy": "http://127.0.0.1:8080",
			"op://v1/ai/key":    "ai-secret-key",
			"op://v1/pj/key":    "pj-secret-key",
			"op://v1/sc/key":    "sc-secret-key",
			"op://v1/jv/key":    "jv-secret-key",
			"op://v1/jv/proxy":  "http://127.0.0.1:8888",
		},
	}
	got, opErrors := resolveOnePasswordConfig(context.Background(), fake, cfg, slog.New(slog.DiscardHandler))
	if len(opErrors) != 0 {
		t.Fatalf("unexpected opErrors: %v", opErrors)
	}
	if got.Proxy == nil || got.Proxy.Host != "127.0.0.1:8080" || got.ProxyRef != "" {
		t.Errorf("resolved proxy = (%v, ref=%q)", got.Proxy, got.ProxyRef)
	}
	if got.HuntMail.URL.Reveal() != "https://mail.example.workers.dev/secretpath" || got.HuntMail.Key.Reveal() != "hm-secret-key" {
		t.Errorf("resolved HuntMail unexpected")
	}
	if got.AIKey.Reveal() != "ai-secret-key" || got.PojiaKey.Reveal() != "pj-secret-key" || got.ScanKey.Reveal() != "sc-secret-key" {
		t.Errorf("resolved integration keys unexpected")
	}
	if got.JevKey.Reveal() != "jv-secret-key" || got.JevProxy != "http://127.0.0.1:8888" {
		t.Errorf("resolved Jev unexpected")
	}

	// Failing proxy ref must fail closed; failing Jev proxy must clear JevKey too; other groups survive.
	fakeFail := &fakeOnePasswordClient{
		refs: map[string]string{
			"op://v1/hm/url": "https://mail.example.workers.dev/secretpath",
			"op://v1/hm/key": "hm-secret-key",
			"op://v1/ai/key": "ai-secret-key",
			"op://v1/pj/key": "pj-secret-key",
			"op://v1/sc/key": "sc-secret-key",
			"op://v1/jv/key": "jv-secret-key",
		},
		errs: map[string]error{
			"op://v1/net/proxy": fmt.Errorf("vault locked"),
			"op://v1/jv/proxy":  fmt.Errorf("missing"),
		},
	}
	gotFail, failErrs := resolveOnePasswordConfig(context.Background(), fakeFail, cfg, slog.New(slog.DiscardHandler))
	if failErrs[config.GroupNetwork] == "" || failErrs[config.GroupJev] == "" {
		t.Fatalf("expected network and jev errors, got %v", failErrs)
	}
	if gotFail.Proxy == nil || gotFail.Proxy.Host != unresolvedProxyHost {
		t.Errorf("expected fail-closed proxy %q, got %v", unresolvedProxyHost, gotFail.Proxy)
	}
	if gotFail.JevKey != "" || gotFail.JevProxy != "" {
		t.Errorf("expected Jev to fail closed, got key=%q proxy=%q", gotFail.JevKey, gotFail.JevProxy)
	}
	if gotFail.AIKey.Reveal() != "ai-secret-key" || gotFail.ScanKey.Reveal() != "sc-secret-key" {
		t.Errorf("unrelated integrations should remain active")
	}
}

type fakeOnePasswordFullClient struct {
	fakeOnePasswordClient
	vaultListCalls int
	envs           []onepassword.Environment
	envSecrets     map[string][]onepassword.EnvironmentSecret
	envErr         error
	revealCalls    []bool
	items          map[string][]onepassword.Item
	writeErr       error
	nextItemID     int
}

func (f *fakeOnePasswordFullClient) ListVaults(context.Context) ([]onepassword.Vault, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vaultListCalls++
	return slices.Clone(f.vaults), nil
}

func (f *fakeOnePasswordFullClient) ListItems(_ context.Context, vaultID string) ([]onepassword.ItemSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []onepassword.ItemSummary
	for _, it := range f.items[vaultID] {
		out = append(out, it.ItemSummary)
	}
	return out, nil
}

func (f *fakeOnePasswordFullClient) ListEnvironments(context.Context) ([]onepassword.Environment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.envErr != nil {
		return nil, f.envErr
	}
	return slices.Clone(f.envs), nil
}

func (f *fakeOnePasswordFullClient) ListEnvironmentSecrets(_ context.Context, envNameOrID string, reveal bool) ([]onepassword.EnvironmentSecret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revealCalls = append(f.revealCalls, reveal)
	if f.envErr != nil {
		return nil, f.envErr
	}
	raw := f.envSecrets[envNameOrID]
	out := make([]onepassword.EnvironmentSecret, len(raw))
	for i, s := range raw {
		out[i] = onepassword.EnvironmentSecret{
			Name:      s.Name,
			Concealed: s.Concealed,
		}
		if reveal {
			out[i].Value = s.Value
		}
	}
	return out, nil
}

func (f *fakeOnePasswordFullClient) UpsertEnvironmentSecret(context.Context, string, string, string, bool) error {
	return nil
}

func (f *fakeOnePasswordFullClient) CreateItem(_ context.Context, params onepassword.ItemWriteParams) (onepassword.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return onepassword.Item{}, f.writeErr
	}
	if f.items == nil {
		f.items = map[string][]onepassword.Item{}
	}
	f.nextItemID++
	it := onepassword.Item{
		ItemSummary: onepassword.ItemSummary{
			ID:       fmt.Sprintf("item-%d", f.nextItemID),
			VaultID:  params.VaultID,
			Title:    params.Title,
			Category: params.Category,
			URLs:     slices.Clone(params.URLs),
			Tags:     slices.Clone(params.Tags),
		},
	}
	for _, pf := range params.Fields {
		it.Fields = append(it.Fields, onepassword.ItemField{
			ID:           pf.ID,
			Title:        pf.Title,
			SectionTitle: pf.SectionTitle,
			Type:         pf.Type,
			Purpose:      pf.Purpose,
			Value:        pf.Value,
		})
	}
	f.items[params.VaultID] = append(f.items[params.VaultID], it)
	return it, nil
}

func (f *fakeOnePasswordFullClient) UpdateItem(_ context.Context, vaultID, itemID string, params onepassword.ItemWriteParams) (onepassword.Item, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return onepassword.Item{}, f.writeErr
	}
	list := f.items[vaultID]
	for i := range list {
		if list[i].ID == itemID {
			list[i].Title = params.Title
			list[i].URLs = slices.Clone(params.URLs)
			list[i].Tags = slices.Clone(params.Tags)
			list[i].Fields = nil
			for _, pf := range params.Fields {
				list[i].Fields = append(list[i].Fields, onepassword.ItemField{
					ID:           pf.ID,
					Title:        pf.Title,
					SectionTitle: pf.SectionTitle,
					Type:         pf.Type,
					Purpose:      pf.Purpose,
					Value:        pf.Value,
				})
			}
			f.items[vaultID] = list
			return list[i], nil
		}
	}
	return onepassword.Item{}, errors.New("item not found")
}

func setupOnePasswordTestDB(t *testing.T, savedValues map[string]string, setupFn func(ctx context.Context, st *store.Store, dataDir string)) (string, *overrides.Saved, config.Config) {
	t.Helper()
	ctx := context.Background()
	dataDir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dataDir, "huntdeck.db"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	migs, err := db.Migrations()
	if err != nil {
		t.Fatalf("db.Migrations: %v", err)
	}
	if _, err := d.Migrate(ctx, migs, filepath.Join(dataDir, "backups"), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	st := store.New(d, nil)
	src := config.Source{
		LookupEnv: func(k string) (string, bool) {
			if k == "HUNTDECK_DATA_DIR" {
				return dataDir, true
			}
			return os.LookupEnv(k)
		},
		ReadFile: os.ReadFile,
	}
	saved := overrides.New(st, dataDir, src)
	if err := saved.Initialize(ctx); err != nil {
		t.Fatalf("saved.Initialize: %v", err)
	}
	if len(savedValues) > 0 {
		changes := make(map[string]*string, len(savedValues))
		for k, v := range savedValues {
			val := v
			changes[k] = &val
		}
		if err := saved.Save(ctx, changes); err != nil {
			t.Fatalf("saved.Save: %v", err)
		}
	}
	if setupFn != nil {
		setupFn(ctx, st, dataDir)
	}
	cfg, err := saved.Config(ctx)
	if err != nil {
		t.Fatalf("saved.Config: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return dataDir, saved, cfg
}

func seedHeldTestCred(t *testing.T, ctx context.Context, st *store.Store, dataDir, plat, handle, name, scopeID, scopeName, user, pass string) {
	t.Helper()
	var progID int64
	if err := st.Write(ctx, func(tx *store.Tx) error {
		id, err := tx.UpsertProgram(ctx, plat, platform.Program{
			Handle: handle,
			Name:   name,
			URL:    "https://example.com/" + handle,
			State:  "open",
		})
		progID = id
		return err
	}); err != nil {
		t.Fatalf("UpsertProgram: %v", err)
	}
	box, err := secretbox.LoadOrCreate(filepath.Join(dataDir, secretbox.KeyFile))
	if err != nil {
		t.Fatalf("LoadOrCreate key: %v", err)
	}
	rawJSON, _ := json.Marshal(map[string]any{
		"values": map[string]string{
			"username": user,
			"password": pass,
		},
		"details": "seeded credential",
	})
	sealedVal, err := box.Seal(fmt.Sprintf("test-credentials/%d/%s", progID, scopeID), string(rawJSON))
	if err != nil {
		t.Fatalf("box.Seal: %v", err)
	}
	now := time.Now().UTC()
	if err := st.SaveTestCredentials(ctx, progID, []store.TestCredentialRow{
		{
			ScopeID:   scopeID,
			Scope:     scopeName,
			Offered:   true,
			Held:      true,
			Sealed:    sealedVal,
			ClaimedAt: &now,
		},
	}, now); err != nil {
		t.Fatalf("SaveTestCredentials: %v", err)
	}
}

func TestApplyOnePasswordEnvironment(t *testing.T) {
	t.Run("injects allow-listed fields, ignores disallowed, respects app_settings, resolves op://", func(t *testing.T) {
		_, saved, cfg := setupOnePasswordTestDB(t, map[string]string{
			"HUNTDECK_1PASSWORD_PROVIDER":    onepassword.ProviderServiceAccount,
			"HUNTDECK_1PASSWORD_TOKEN":       "ops_env_test_token",
			"HUNTDECK_1PASSWORD_ENVIRONMENT": "huntdeck-prod",
			"HUNTDECK_PASSWORD":              "real-access-pass",
			"HUNTDECK_ALLOWED_HOSTS":         "127.0.0.1:8080",
			"IH_API_KEY":                     "explicit-saved-ih-key",
		}, nil)

		var logBuf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

		fake := &fakeOnePasswordFullClient{
			fakeOnePasswordClient: fakeOnePasswordClient{
				refs: map[string]string{
					"op://v1/h1/user": "resolved-h1-user",
					"op://v1/h1/tok":  "resolved-h1-token",
				},
			},
			envSecrets: map[string][]onepassword.EnvironmentSecret{
				"huntdeck-prod": {
					{Name: "H1_USERNAME", Value: "op://v1/h1/user", Concealed: false},
					{Name: "H1_TOKEN", Value: "op://v1/h1/tok", Concealed: true},
					{Name: "HUNTDECK_AI_BASE_URL", Value: "https://api.example.com/v1", Concealed: false},
					{Name: "HUNTDECK_AI_MODEL", Value: "gpt-test", Concealed: false},
					{Name: "HUNTDECK_AI_KEY", Value: "env-ai-secret-val", Concealed: true},
					// Explicit app_settings value must win:
					{Name: "IH_API_KEY", Value: "env-ih-should-lose", Concealed: true},
					// Disallowed bootstrap / access-gate / 1Password fields must be ignored:
					{Name: "HUNTDECK_PASSWORD", Value: "evil-password-override", Concealed: true},
					{Name: "HUNTDECK_READ_ONLY", Value: "true", Concealed: false},
					{Name: "HUNTDECK_ALLOWED_HOSTS", Value: "evil.example.com", Concealed: false},
					{Name: "HUNTDECK_1PASSWORD_TOKEN", Value: "evil-op-token", Concealed: true},
					{Name: "HUNTDECK_1PASSWORD_ENVIRONMENT", Value: "other-env", Concealed: false},
					{Name: "HUNTDECK_1PASSWORD_VAULT", Value: "evil-vault", Concealed: false},
					{Name: "HUNTDECK_1PASSWORD_CREDS_VAULT", Value: "evil-creds-vault", Concealed: false},
					{Name: "HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS", Value: "true", Concealed: false},
				},
			},
		}

		merged, envErr := applyOnePasswordEnvironment(context.Background(), fake, saved, cfg, log)
		if envErr != "" {
			t.Fatalf("unexpected envErr: %q", envErr)
		}
		// Log must report disallowed count only, never values or disallowed names.
		logText := logBuf.String()
		if !strings.Contains(logText, "count=8") {
			t.Errorf("expected ignored count=8 in log, got: %s", logText)
		}
		for _, forbidden := range []string{"evil-password-override", "evil-op-token", "env-ai-secret-val", "evil.example.com"} {
			if strings.Contains(logText, forbidden) {
				t.Errorf("log leaked %q: %s", forbidden, logText)
			}
		}

		// Explicit saved value must take precedence.
		if merged.IssueHunt.APIKey.Reveal() != "explicit-saved-ih-key" {
			t.Errorf("IH_API_KEY = %q, want explicit-saved-ih-key", merged.IssueHunt.APIKey.Reveal())
		}
		// Disallowed fields must remain untouched.
		if merged.Password.Reveal() != "real-access-pass" {
			t.Errorf("HUNTDECK_PASSWORD was overridden")
		}
		if merged.ReadOnly {
			t.Errorf("HUNTDECK_READ_ONLY was overridden to true")
		}
		if slices.Contains(merged.AllowedHosts, "evil.example.com") {
			t.Errorf("HUNTDECK_ALLOWED_HOSTS was overridden: %v", merged.AllowedHosts)
		}
		if merged.OnePassword.Token.Reveal() != "ops_env_test_token" ||
			merged.OnePassword.Environment != "huntdeck-prod" ||
			merged.OnePassword.Vault != "" ||
			merged.OnePassword.CredsVault != "" ||
			merged.OnePassword.AutoSyncCreds {
			t.Errorf("OnePassword config was altered: %+v", merged.OnePassword)
		}
		// Allow-listed integration values injected.
		if merged.AIBaseURL != "https://api.example.com/v1" || merged.AIModel != "gpt-test" || merged.AIKey.Reveal() != "env-ai-secret-val" {
			t.Errorf("AI fields not injected: url=%q model=%q", merged.AIBaseURL, merged.AIModel)
		}
		// Works seamlessly with resolveOnePasswordConfig.
		resolved, opErrs := resolveOnePasswordConfig(context.Background(), fake, merged, log)
		if len(opErrs) != 0 {
			t.Fatalf("unexpected opErrs: %v", opErrs)
		}
		if resolved.HackerOne.Username != "resolved-h1-user" || resolved.HackerOne.Token.Reveal() != "resolved-h1-token" {
			t.Errorf("resolved H1 = (%q, %q)", resolved.HackerOne.Username, resolved.HackerOne.Token.Reveal())
		}
	})

	t.Run("non-service-account mode returns error", func(t *testing.T) {
		_, saved, cfg := setupOnePasswordTestDB(t, map[string]string{
			"HUNTDECK_1PASSWORD_PROVIDER":    onepassword.ProviderConnect,
			"HUNTDECK_1PASSWORD_URL":         "http://127.0.0.1:8081",
			"HUNTDECK_1PASSWORD_TOKEN":       "connect-tok",
			"HUNTDECK_1PASSWORD_ENVIRONMENT": "huntdeck-prod",
		}, nil)
		fake := &fakeOnePasswordClient{}
		got, errMsg := applyOnePasswordEnvironment(context.Background(), fake, saved, cfg, slog.New(slog.DiscardHandler))
		if !strings.Contains(errMsg, "Service Account") {
			t.Fatalf("errMsg = %q, want Service Account error", errMsg)
		}
		if got.HackerOne.Username != cfg.HackerOne.Username {
			t.Fatalf("cfg should be unchanged on error")
		}
	})

	t.Run("redacts secret values on invalid config load", func(t *testing.T) {
		_, saved, cfg := setupOnePasswordTestDB(t, map[string]string{
			"HUNTDECK_1PASSWORD_PROVIDER":    onepassword.ProviderServiceAccount,
			"HUNTDECK_1PASSWORD_TOKEN":       "ops_tok_123",
			"HUNTDECK_1PASSWORD_ENVIRONMENT": "huntdeck-prod",
		}, nil)
		const badSecret = "bad-secret-value-xyz"
		fake := &fakeOnePasswordFullClient{
			envSecrets: map[string][]onepassword.EnvironmentSecret{
				"huntdeck-prod": {
					{Name: "H1_RATE", Value: badSecret, Concealed: true},
				},
			},
		}
		_, errMsg := applyOnePasswordEnvironment(context.Background(), fake, saved, cfg, slog.New(slog.DiscardHandler))
		if errMsg == "" {
			t.Fatal("expected error for invalid H1_RATE")
		}
		if strings.Contains(errMsg, badSecret) {
			t.Fatalf("errMsg leaked secret: %q", errMsg)
		}
	})
}

func TestNewTestCredSyncer(t *testing.T) {
	fake := &fakeOnePasswordFullClient{
		fakeOnePasswordClient: fakeOnePasswordClient{
			vaults: []onepassword.Vault{
				{ID: "v-default", Title: "General"},
				{ID: "v-creds", Title: "Test Creds"},
			},
		},
	}
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))
	cb := newTestCredSyncer(fake, config.OnePassword{
		Provider:   onepassword.ProviderServiceAccount,
		Token:      "ops_tok",
		Vault:      "General",
		CredsVault: "test creds", // case-insensitive title match, takes precedence over Vault
	}, log)

	const secretPw = "super-secret-test-cred-pw"
	cred := testcreds.Credential{
		ScopeID:  "scope-1",
		Scope:    "app.example.com",
		Username: "tester@example.com",
		Password: secretPw,
		Values:   map[string]string{"username": "tester@example.com", "password": secretPw},
	}
	cb(context.Background(), "hackerone", "acme", "Acme Corp", "https://hackerone.com/acme", cred)
	cb(context.Background(), "hackerone", "acme", "Acme Corp", "https://hackerone.com/acme", cred)

	if fake.vaultListCalls != 1 {
		t.Errorf("vaultListCalls = %d, want 1 (cached)", fake.vaultListCalls)
	}
	if len(fake.items["v-creds"]) != 1 {
		t.Fatalf("items in v-creds = %d, want 1 (upserted)", len(fake.items["v-creds"]))
	}
	if len(fake.items["v-default"]) != 0 {
		t.Fatalf("items written to wrong vault v-default")
	}
	logText := logBuf.String()
	if strings.Contains(logText, secretPw) {
		t.Fatalf("log leaked test credential password: %s", logText)
	}
	if !strings.Contains(logText, "created=true") || !strings.Contains(logText, "created=false") {
		t.Errorf("expected created=true then created=false in log: %s", logText)
	}
}

func TestOnePasswordCLISubcommands(t *testing.T) {
	const opToken = "ops_cli_secret_token_999"
	const envSecretVal = "super-secret-env-val-888"
	const credPass = "super-secret-cred-pass-777"
	const resolvedVal = "resolved-secret-val-666"

	dataDir, _, _ := setupOnePasswordTestDB(t, map[string]string{
		"HUNTDECK_1PASSWORD_PROVIDER":        onepassword.ProviderServiceAccount,
		"HUNTDECK_1PASSWORD_TOKEN":           opToken,
		"HUNTDECK_1PASSWORD_VAULT":           "Hunting",
		"HUNTDECK_1PASSWORD_CREDS_VAULT":     "Creds",
		"HUNTDECK_1PASSWORD_ENVIRONMENT":     "prod-env",
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS": "true",
		"HUNTDECK_CHROME_1PASSWORD_EXT":      "true",
		"H1_USERNAME":                        "op://v1/h1/user",
		"H1_TOKEN":                           "op://v1/h1/token",
		"HUNTDECK_POJIA_KEY":                 "op://v1/pojia/key",
		"IH_API_KEY":                         "local-plain-ih-key",
	}, func(ctx context.Context, st *store.Store, dir string) {
		seedHeldTestCred(t, ctx, st, dir, "hackerone", "acme", "Acme Corp", "s1", "app.example.com", "alice@example.com", credPass)
		if _, err := st.SaveNotifyChannel(ctx, store.NotifyChannel{
			Name:    "discord-main",
			Kind:    store.NotifyDiscord,
			Config:  (notify.Config{URL: "op://v1/notify/discord"}).JSON(),
			Enabled: true,
		}); err != nil {
			t.Fatalf("SaveNotifyChannel: %v", err)
		}
	})

	newFake := func() *fakeOnePasswordFullClient {
		return &fakeOnePasswordFullClient{
			fakeOnePasswordClient: fakeOnePasswordClient{
				vaults: []onepassword.Vault{
					{ID: "v-hunt", Title: "Hunting"},
					{ID: "v-creds", Title: "Creds"},
					{ID: "v-alt", Title: "Alt"},
				},
				refs: map[string]string{
					"op://v1/h1/user":        "alice",
					"op://v1/h1/token":       resolvedVal,
					"op://v1/pojia/key":      resolvedVal,
					"op://v1/notify/discord": "https://discord.com/api/webhooks/1/abc",
				},
			},
			envs: []onepassword.Environment{
				{ID: "env-1", Name: "prod-env", ContentVersion: 3, UpdatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)},
			},
			envSecrets: map[string][]onepassword.EnvironmentSecret{
				"prod-env": {
					{Name: "H1_TOKEN", Value: envSecretVal, Concealed: true},
					{Name: "HUNTDECK_PASSWORD", Value: envSecretVal, Concealed: true},
					{Name: "UNKNOWN_VAR", Value: envSecretVal, Concealed: false},
				},
			},
		}
	}

	assertNoLeaks := func(t *testing.T, out, errOut string) {
		t.Helper()
		combined := out + "\n" + errOut
		for _, s := range []string{opToken, envSecretVal, credPass, resolvedVal, "local-plain-ih-key"} {
			if strings.Contains(combined, s) {
				t.Fatalf("CLI output leaked secret %q:\n%s", s, combined)
			}
		}
	}

	t.Run("status text and json", func(t *testing.T) {
		var out, errOut bytes.Buffer
		if code := runOnePassword(context.Background(), []string{"status", "--data", dataDir}, &out, &errOut, nil); code != 0 {
			t.Fatalf("status exit = %d, stderr = %s", code, errOut.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		if !strings.Contains(out.String(), "op:// bindings:       4 (platforms: 2, integrations: 1, notifications: 1)") {
			t.Errorf("unexpected status text:\n%s", out.String())
		}

		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"status", "--data", dataDir, "--json"}, &out, &errOut, nil); code != 0 {
			t.Fatalf("status --json exit = %d, stderr = %s", code, errOut.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		var sum opStatusSummary
		if err := json.Unmarshal(out.Bytes(), &sum); err != nil {
			t.Fatalf("unmarshal status json: %v", err)
		}
		if !sum.Configured || sum.Provider != onepassword.ProviderServiceAccount ||
			!sum.EnvironmentSet || !sum.VaultSet || !sum.CredsVaultSet ||
			!sum.AutoSyncCreds || !sum.BrowserExtension ||
			sum.Bindings.Platforms != 2 || sum.Bindings.Integrations != 1 || sum.Bindings.Notifications != 1 || sum.Bindings.Total != 4 ||
			sum.LocalSecretGroups != 1 || sum.HeldTestCredPrograms != 1 {
			t.Fatalf("unexpected status summary: %+v", sum)
		}
	})

	t.Run("verify pass and fail with redaction", func(t *testing.T) {
		fc := newFake()
		factory := func(context.Context, config.OnePassword) (onepassword.Client, error) { return fc, nil }
		var out, errOut bytes.Buffer
		if code := runOnePassword(context.Background(), []string{"verify", "--data", dataDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("verify pass exit = %d, stderr = %s, stdout = %s", code, errOut.String(), out.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		var rep opVerifyReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal verify json: %v", err)
		}
		if !rep.OK || rep.Passed != 4 || rep.Failed != 0 {
			t.Fatalf("unexpected verify report: %+v", rep)
		}

		// Fail one binding with secret material inside the error.
		fcFail := newFake()
		fcFail.errs = map[string]error{
			"op://v1/pojia/key": fmt.Errorf("denied %s for %s token %s", resolvedVal, "op://v1/pojia/key", opToken),
		}
		out.Reset()
		errOut.Reset()
		code := runOnePassword(context.Background(), []string{"verify", "--data", dataDir}, &out, &errOut,
			func(context.Context, config.OnePassword) (onepassword.Client, error) { return fcFail, nil })
		if code != 1 {
			t.Fatalf("verify fail exit = %d, want 1", code)
		}
		assertNoLeaks(t, out.String(), errOut.String())
		if strings.Contains(out.String(), "op://v1/pojia/key") {
			t.Fatalf("verify output leaked raw op:// ref:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "Passed: 3, Failed: 1") {
			t.Errorf("unexpected verify text:\n%s", out.String())
		}
	})

	t.Run("vaults text and json", func(t *testing.T) {
		fc := newFake()
		factory := func(context.Context, config.OnePassword) (onepassword.Client, error) { return fc, nil }
		var out, errOut bytes.Buffer
		if code := runOnePassword(context.Background(), []string{"vaults", "--data", dataDir}, &out, &errOut, factory); code != 0 {
			t.Fatalf("vaults exit = %d, stderr = %s", code, errOut.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		if !strings.Contains(out.String(), "v-hunt") || !strings.Contains(out.String(), "Hunting") {
			t.Errorf("unexpected vaults text:\n%s", out.String())
		}

		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"vaults", "--data", dataDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("vaults --json exit = %d", code)
		}
		var vr struct {
			Vaults []onepassword.Vault `json:"vaults"`
		}
		if err := json.Unmarshal(out.Bytes(), &vr); err != nil {
			t.Fatalf("unmarshal vaults json: %v", err)
		}
		if len(vr.Vaults) != 3 {
			t.Fatalf("got %d vaults, want 3", len(vr.Vaults))
		}
	})

	t.Run("environments list, metadata reveal=false, non-sa refusal", func(t *testing.T) {
		fc := newFake()
		factory := func(context.Context, config.OnePassword) (onepassword.Client, error) { return fc, nil }
		var out, errOut bytes.Buffer
		if code := runOnePassword(context.Background(), []string{"environments", "--data", dataDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("environments exit = %d, stderr = %s", code, errOut.String())
		}
		if !strings.Contains(out.String(), "prod-env") {
			t.Errorf("unexpected environments json:\n%s", out.String())
		}

		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"environments", "--name", "prod-env", "--data", dataDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("environments --name exit = %d, stderr = %s", code, errOut.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		if len(fc.revealCalls) != 1 || fc.revealCalls[0] {
			t.Fatalf("expected reveal=false, got %v", fc.revealCalls)
		}
		var er struct {
			Environment string            `json:"environment"`
			Variables   []opEnvSecretInfo `json:"variables"`
		}
		if err := json.Unmarshal(out.Bytes(), &er); err != nil {
			t.Fatalf("unmarshal env vars json: %v", err)
		}
		if len(er.Variables) != 3 || !er.Variables[0].Recognized || er.Variables[0].Group != "hackerone" || !er.Variables[0].Concealed {
			t.Fatalf("unexpected env vars: %+v", er.Variables)
		}
		if er.Variables[1].Recognized || er.Variables[2].Recognized {
			t.Fatalf("disallowed/unknown vars should not be recognized: %+v", er.Variables)
		}

		// Non-Service-Account client must refuse.
		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"environments", "--data", dataDir}, &out, &errOut,
			func(context.Context, config.OnePassword) (onepassword.Client, error) {
				return &fakeOnePasswordClient{}, nil
			}); code != 1 {
			t.Fatalf("non-SA environments exit = %d, want 1", code)
		}
	})

	t.Run("sync-creds create, update, vault flag, program filter, failure redaction", func(t *testing.T) {
		fc := newFake()
		factory := func(context.Context, config.OnePassword) (onepassword.Client, error) { return fc, nil }
		var out, errOut bytes.Buffer

		// Invalid --program exits 2.
		if code := runOnePassword(context.Background(), []string{"sync-creds", "--program", "invalid", "--data", dataDir}, &out, &errOut, factory); code != 2 {
			t.Fatalf("invalid --program exit = %d, want 2", code)
		}

		// Create in CredsVault ("Creds" -> "v-creds").
		if code := runOnePassword(context.Background(), []string{"sync-creds", "--program", "h1/acme", "--data", dataDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("sync-creds create exit = %d, stderr = %s", code, errOut.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		var sc opSyncCredsSummary
		if err := json.Unmarshal(out.Bytes(), &sc); err != nil {
			t.Fatalf("unmarshal sync-creds json: %v", err)
		}
		if sc.Total != 1 || sc.Created != 1 || sc.Updated != 0 || sc.Failed != 0 {
			t.Fatalf("unexpected create summary: %+v", sc)
		}

		// Second run updates the same item.
		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"sync-creds", "--data", dataDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("sync-creds update exit = %d, stderr = %s", code, errOut.String())
		}
		if err := json.Unmarshal(out.Bytes(), &sc); err != nil {
			t.Fatalf("unmarshal sync-creds update json: %v", err)
		}
		if sc.Total != 1 || sc.Created != 0 || sc.Updated != 1 || sc.Failed != 0 {
			t.Fatalf("unexpected update summary: %+v", sc)
		}

		// --vault overrides CredsVault.
		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"sync-creds", "--vault", "v-alt", "--data", dataDir}, &out, &errOut, factory); code != 0 {
			t.Fatalf("sync-creds --vault exit = %d, stderr = %s", code, errOut.String())
		}
		if len(fc.items["v-alt"]) != 1 {
			t.Fatalf("expected item created in v-alt")
		}

		// Write error exits 1 and redacts secret password.
		fc.writeErr = errors.New("write denied with " + credPass)
		out.Reset()
		errOut.Reset()
		if code := runOnePassword(context.Background(), []string{"sync-creds", "--vault", "v-alt", "--data", dataDir}, &out, &errOut, factory); code != 1 {
			t.Fatalf("sync-creds failure exit = %d, want 1", code)
		}
		assertNoLeaks(t, out.String(), errOut.String())
	})

	t.Run("read-only refusal and unconfigured refusal", func(t *testing.T) {
		t.Setenv("HUNTDECK_READ_ONLY", "true")
		roDir, _, _ := setupOnePasswordTestDB(t, nil, nil)
		factory := func(context.Context, config.OnePassword) (onepassword.Client, error) {
			t.Fatal("factory must not be called in read-only mode")
			return nil, nil
		}
		for _, sub := range []string{"verify", "vaults", "environments", "sync-creds"} {
			var out, errOut bytes.Buffer
			if code := runOnePassword(context.Background(), []string{sub, "--data", roDir}, &out, &errOut, factory); code != 1 {
				t.Errorf("read-only %s exit = %d, want 1 (stderr=%s)", sub, code, errOut.String())
			}
		}
		var out, errOut bytes.Buffer
		if code := runOnePassword(context.Background(), []string{"status", "--data", roDir, "--json"}, &out, &errOut, factory); code != 0 {
			t.Fatalf("read-only status exit = %d, stderr = %s", code, errOut.String())
		}
		if !strings.Contains(out.String(), `"read_only": true`) {
			t.Errorf("expected read_only=true in status json:\n%s", out.String())
		}
	})

	t.Run("status command prints 1Password summary without secrets", func(t *testing.T) {
		t.Setenv("HUNTDECK_DATA_DIR", dataDir)
		t.Setenv("HUNTDECK_READ_ONLY", "false")
		var out, errOut bytes.Buffer
		if code := statusCmd(nil, &out, &errOut); code != 0 {
			t.Fatalf("statusCmd exit = %d, stderr = %s", code, errOut.String())
		}
		assertNoLeaks(t, out.String(), errOut.String())
		if !strings.Contains(out.String(), "1Password: provider=service_account bindings=4 environment=on auto-sync=on browser-ext=on") {
			t.Errorf("missing 1Password summary line in status output:\n%s", out.String())
		}
	})
}
