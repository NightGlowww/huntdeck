package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

func unsetConfigurationEnv(t *testing.T, name string) {
	t.Helper()
	value, existed := os.LookupEnv(name)
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(name, value)
		} else {
			_ = os.Unsetenv(name)
		}
	})
}

func appConfigurationFixture(t *testing.T) string {
	t.Helper()
	for _, field := range config.Managed {
		for _, name := range append([]string{field.Name}, field.Aliases...) {
			unsetConfigurationEnv(t, name)
			unsetConfigurationEnv(t, name+"_FILE")
		}
	}
	dir := t.TempDir()
	t.Setenv("HUNTDECK_DATA_DIR", dir)
	t.Setenv("HUNTDECK_READ_ONLY", "false")
	t.Setenv("HUNTDECK_SEED_URL", "off")
	t.Setenv("HUNTDECK_PASSWORD", "fixture-access-password")
	return dir
}

type configurationFixtureTransport struct {
	base     http.RoundTripper
	external *atomic.Int32
}

func (t configurationFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ip := net.ParseIP(r.URL.Hostname())
	if ip == nil || !ip.IsLoopback() {
		t.external.Add(1)
		return nil, errors.New("external HTTP disabled in configuration fixture")
	}
	return t.base.RoundTrip(r)
}

func TestApplicationConfigurationSurvivesEnvironmentRemoval(t *testing.T) {
	dir := appConfigurationFixture(t)
	var external atomic.Int32
	transport := http.DefaultTransport
	http.DefaultTransport = configurationFixtureTransport{base: transport, external: &external}
	t.Cleanup(func() { http.DefaultTransport = transport })
	t.Setenv("HUNTDECK_AI_BASE_URL", "http://127.0.0.1:1")
	t.Setenv("HUNTDECK_AI_MODEL", "fixture-model")
	t.Setenv("HUNTDECK_AI_KEY", "fixture-model-key")
	var logs bytes.Buffer
	a, ok := openApp(t.Context(), &logs, true)
	if !ok {
		t.Fatalf("first application start failed: %s", logs.String())
	}
	a.close()
	// A stale, invalid legacy value must not prevent opening the store or
	// replace a setting after the one-time import has finished.
	t.Setenv("BC_RATE", "not-a-number")
	t.Setenv("HUNTDECK_PASSWORD", "stale-env-password")
	unsetConfigurationEnv(t, "HUNTDECK_AI_BASE_URL")
	unsetConfigurationEnv(t, "HUNTDECK_AI_MODEL")
	unsetConfigurationEnv(t, "HUNTDECK_AI_KEY")
	unsetConfigurationEnv(t, "HUNTDECK_SEED_URL")
	logs.Reset()
	a, ok = openApp(t.Context(), &logs, true)
	if !ok {
		t.Fatalf("stored configuration did not survive restart: %s", logs.String())
	}
	if a.cfg.Password.Reveal() != "fixture-access-password" || a.cfg.AIModel != "fixture-model" || a.cfg.AIKey.Reveal() != "fixture-model-key" || a.cfg.SeedURL != "" {
		t.Error("runtime settings changed with the legacy environment")
	}
	empty := ""
	if err := a.saved.Save(t.Context(), map[string]*string{"HUNTDECK_AI_BASE_URL": &empty, "HUNTDECK_AI_MODEL": &empty, "HUNTDECK_AI_KEY": &empty}); err != nil {
		t.Fatal(err)
	}
	a.close()
	t.Setenv("HUNTDECK_AI_BASE_URL", "http://127.0.0.1:2")
	t.Setenv("HUNTDECK_AI_MODEL", "obsolete-model")
	t.Setenv("HUNTDECK_AI_KEY", "obsolete-key")
	got, err := loadReadOnlyConfig(t.Context(), dir)
	if err != nil || got.AIBaseURL != "" || got.AIModel != "" || got.AIKey != "" {
		t.Fatal("clearing a connection revived legacy configuration")
	}
	if external.Load() != 0 {
		t.Fatal("configuration startup attempted external network access")
	}
}

func TestReadOnlyConfigurationDoesNotInitializeOrRepairPolls(t *testing.T) {
	dir := appConfigurationFixture(t)
	d, err := db.Open(t.Context(), filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(t.Context(), migrations, filepath.Join(dir, "backups"), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadReadOnlyConfig(t.Context(), dir); !errors.Is(err, overrides.ErrNotInitialized) {
		t.Fatalf("an uninitialized database was not explicitly refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, secretbox.KeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reading configuration created an encryption key")
	}
	st := store.New(d, nil)
	saved := overrides.New(st, dir, config.OSSource)
	if err := saved.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartRun(t.Context(), "fake", "full", "manual", time.Hour); err != nil {
		t.Fatal(err)
	}
	before, err := st.AppSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HUNTDECK_DATA_DIR", "")
	t.Setenv("HUNTDECK_DATA_DIR_FILE", "/not-used-by-an-explicit-data-option")
	if cfg, err := loadReadOnlyConfig(t.Context(), dir); err != nil || cfg.DataDir != dir {
		t.Fatal(err)
	}
	after, err := st.AppSettings(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("reading operational configuration changed saved state")
	}
	if runs, err := st.RunningRuns(t.Context()); err != nil || len(runs) != 1 {
		t.Fatal("a read-only configuration command changed an active poll")
	}
}

func TestAICheckUsesSavedConfiguration(t *testing.T) {
	dir := appConfigurationFixture(t)
	var current, obsolete atomic.Int32
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Model string `json:"model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Model != "saved-fixture-model" || r.Header.Get("Authorization") != "Bearer saved-fixture-key" {
			http.Error(w, "wrong fixture configuration", http.StatusBadRequest)
			return
		}
		current.Add(1)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"answer\":\"ok\"}"}}]}`)
	}))
	defer model.Close()
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		obsolete.Add(1)
		http.Error(w, "obsolete environment configuration", http.StatusBadRequest)
	}))
	defer old.Close()
	t.Setenv("HUNTDECK_AI_BASE_URL", model.URL)
	t.Setenv("HUNTDECK_AI_MODEL", "saved-fixture-model")
	t.Setenv("HUNTDECK_AI_KEY", "saved-fixture-key")
	var logs bytes.Buffer
	a, ok := openApp(context.Background(), &logs, true)
	if !ok {
		t.Fatalf("fixture startup failed: %s", logs.String())
	}
	a.close()
	t.Setenv("HUNTDECK_AI_BASE_URL", old.URL)
	t.Setenv("HUNTDECK_AI_MODEL", "old-env-model")
	t.Setenv("HUNTDECK_AI_KEY", "old-env-key")
	var out, failures bytes.Buffer
	if code := aiCheckCmd([]string{"--data", dir}, &out, &failures); code != 0 || current.Load() != 1 || obsolete.Load() != 0 {
		t.Fatalf("AI check did not use application settings: code=%d current=%d obsolete=%d error=%s", code, current.Load(), obsolete.Load(), failures.String())
	}
	if bytes.Contains(out.Bytes(), []byte("saved-fixture-key")) || bytes.Contains(failures.Bytes(), []byte("saved-fixture-key")) {
		t.Fatal("AI check printed its credential")
	}
}

func TestAppTimezoneResetUsesProductDefault(t *testing.T) {
	appConfigurationFixture(t)
	var logs bytes.Buffer
	a, ok := openApp(t.Context(), &logs, true)
	if !ok {
		t.Fatalf("fixture startup failed: %s", logs.String())
	}
	defer a.close()
	a.cfg.Timezone = "Asia/Shanghai"
	if err := a.store.Write(t.Context(), func(tx *store.Tx) error { return tx.PutSetting(t.Context(), store.TimezoneSetting, "Asia/Shanghai") }); err != nil {
		t.Fatal(err)
	}
	if a.zone(t.Context()).String() != "Asia/Shanghai" {
		t.Fatal("the saved display preference was not used")
	}
	if err := a.store.Write(t.Context(), func(tx *store.Tx) error { return tx.DeleteSetting(t.Context(), store.TimezoneSetting) }); err != nil {
		t.Fatal(err)
	}
	if a.zone(t.Context()).String() != config.DefaultTimezone {
		t.Fatal("reset restored a stale loaded preference instead of the product default")
	}
}
