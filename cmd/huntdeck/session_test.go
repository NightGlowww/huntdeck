package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
	"github.com/mdpsec/huntdeck/internal/web"
)

func TestSessionWritesOnlyPrivateCookieFile(t *testing.T) {
	for _, tc := range []struct{ name, origin, password, secure, required string }{
		{"http", "http://127.0.0.1:8080", "fixture-sensitive-password", "FALSE", "yes"},
		{"https", "https://huntdeck.example", "fixture-sensitive-password", "TRUE", "yes"},
		{"open", "http://127.0.0.1:8080", "", "FALSE", "no"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			to := filepath.Join(t.TempDir(), "session.cookies")
			var stdout, stderr strings.Builder
			reads := 0
			load := func(_ context.Context, dir string) (config.Config, error) {
				reads++
				if dir != "fixture-data" {
					t.Fatal("session did not pass the selected data directory to its read-only reader")
				}
				return config.Config{Password: config.Secret(tc.password)}, nil
			}
			code := runSessionCommand(context.Background(), []string{"--data", "fixture-data", "--url", tc.origin, "--to", to}, &stdout, &stderr, load)
			if code != 0 || reads != 1 || stdout.Len() != 0 || stderr.Len() != 0 {
				t.Fatal("session failed, performed an extra configuration read, or wrote terminal output")
			}
			info, err := os.Stat(to)
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatal("session file is not owner-only")
			}
			body, err := os.ReadFile(to)
			if err != nil || !strings.Contains(string(body), "# HuntDeck-Auth-Required: "+tc.required) {
				t.Fatal("session file lacks its authentication-state marker")
			}
			if tc.password != "" && (strings.Contains(string(body), tc.password) || !strings.Contains(string(body), "\tFALSE\t/\t"+tc.secure+"\t") || !strings.Contains(string(body), "\thd_session\t")) {
				t.Fatal("session file contains a password or has invalid Netscape fields")
			}
			if tc.password == "" && strings.Contains(string(body), "\thd_session\t") {
				t.Fatal("an open installation received a cookie")
			}
		})
	}
}

func TestSessionReadsStoredPasswordWithoutStartupOrEnvironmentFallback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migrations, t.TempDir(), log); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, nil)
	const password = "fixture-stored-access-password"
	source := config.Source{LookupEnv: func(key string) (string, bool) {
		switch key {
		case "HUNTDECK_PASSWORD":
			return password, true
		case "HUNTDECK_SEED_URL":
			return "off", true
		}
		return "", false
	}, ReadFile: os.ReadFile}
	output := filepath.Join(t.TempDir(), "before-init")
	var stdout, stderr strings.Builder
	if code := sessionCmd([]string{"--data", dir, "--to", output}, &stdout, &stderr); code == 0 {
		t.Fatal("uninitialized settings became an anonymous session")
	}
	if _, err := os.Stat(filepath.Join(dir, secretbox.KeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only session command created a key")
	}
	if err := overrides.New(st, dir, source).Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartRun(ctx, "fake", "full", "fixture", time.Hour); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HUNTDECK_PASSWORD", "fixture-obsolete-environment-password")
	t.Setenv("HUNTDECK_PASSWORD_FILE", filepath.Join(t.TempDir(), "must-not-be-read"))
	t.Setenv("HUNTDECK_SEED_URL", "https://example.invalid/must-not-fetch")
	output = filepath.Join(t.TempDir(), "current.cookies")
	stdout.Reset()
	stderr.Reset()
	if code := sessionCmd([]string{"--data", dir, "--to", output}, &stdout, &stderr); code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatal("stored session command failed or wrote terminal output")
	}
	if runs, err := st.RunningRuns(ctx); err != nil || len(runs) != 1 {
		t.Fatal("session command altered a running poll")
	}
	body, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var token string
	for _, line := range strings.Split(string(body), "\n") {
		if fields := strings.Split(line, "\t"); len(fields) == 7 && fields[5] == "hd_session" {
			token = fields[6]
		}
	}
	handler, err := web.NewHandler(web.Deps{Log: log, Store: st, DB: d, Password: password})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/status", nil)
	request.AddCookie(&http.Cookie{Name: "hd_session", Value: token})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatal("stored password did not authenticate the generated cookie")
	}
	if err := os.Rename(filepath.Join(dir, secretbox.KeyFile), filepath.Join(dir, "fixture-key-held")); err != nil {
		t.Fatal(err)
	}
	output = filepath.Join(t.TempDir(), "missing-key.cookies")
	if code := sessionCmd([]string{"--data", dir, "--to", output}, &stdout, &stderr); code == 0 {
		t.Fatal("a missing key fell back to the environment")
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a missing key produced a session file")
	}
	if _, err := os.Stat(filepath.Join(dir, secretbox.KeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("session command replaced a missing key")
	}
}

func TestSessionRefusesUnsafeOutputAndUnreadableConfig(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatal(err)
	}
	load := func(context.Context, string) (config.Config, error) {
		return config.Config{Password: "fixture-password"}, nil
	}
	for _, path := range []string{existing, link, "-"} {
		var stdout, stderr strings.Builder
		if runSessionCommand(context.Background(), []string{"--to", path}, &stdout, &stderr, load) == 0 || stdout.Len() != 0 {
			t.Fatal("session accepted an unsafe output or wrote stdout")
		}
	}
	if body, err := os.ReadFile(existing); err != nil || string(body) != "unchanged" {
		t.Fatal("session overwrote an existing file")
	}
	const secret = "fixture-error-must-not-be-repeated"
	failing := func(context.Context, string) (config.Config, error) { return config.Config{}, errors.New(secret) }
	to := filepath.Join(dir, "must-not-exist")
	var stdout, stderr strings.Builder
	if runSessionCommand(context.Background(), []string{"--to", to}, &stdout, &stderr, failing) == 0 || stdout.Len() != 0 || strings.Contains(stderr.String(), secret) {
		t.Fatal("a failed configuration read became a session or leaked its error value")
	}
	if _, err := os.Stat(to); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed configuration read created an output file")
	}
}

func TestSessionKeepsBootstrapDefaultsInReadOnlyResolver(t *testing.T) {
	output := filepath.Join(t.TempDir(), "defaults.cookies")
	load := func(_ context.Context, dataDir string) (config.Config, error) {
		if dataDir != "" {
			t.Fatal("session bypassed the shared bootstrap defaults")
		}
		return config.Config{}, nil
	}
	var stdout, stderr strings.Builder
	if runSessionCommand(context.Background(), []string{"--to", output}, &stdout, &stderr, load) != 0 {
		t.Fatal("session could not use resolver-owned bootstrap defaults")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	output = filepath.Join(t.TempDir(), "cancelled.cookies")
	if runSessionCommand(ctx, []string{"--to", output}, &stdout, &stderr, load) == 0 {
		t.Fatal("cancelled session operation created a cookie after its deadline")
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("cancelled session left a credential file")
	}
}
