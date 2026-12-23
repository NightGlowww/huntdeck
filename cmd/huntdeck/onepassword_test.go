package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/platform/hackerone"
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
	ps, err := buildPlatforms(runtimeCfg, host)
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
