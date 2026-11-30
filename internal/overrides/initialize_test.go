package overrides

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

func uninitialized(t *testing.T, env map[string]string, files map[string][]byte) (*Saved, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	database, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.Migrate(ctx, migrations, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	st := store.New(database, nil)
	src := config.Source{LookupEnv: func(name string) (string, bool) { value, ok := env[name]; return value, ok }, ReadFile: func(path string) ([]byte, error) {
		value, ok := files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return value, nil
	}}
	return New(st, dir, src), st, dir
}
func legacy(t *testing.T, s *Saved, st *store.Store, values map[string]string) {
	t.Helper()
	box, err := secretbox.LoadOrCreate(s.keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Write(context.Background(), func(tx *store.Tx) error {
		for name, value := range values {
			sealed, err := box.Seal(name, value)
			if err != nil {
				return err
			}
			if err = tx.PutSetting(context.Background(), prefix+name, sealed); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReadOnlyConfigurationDoesNotInitializeOrConsumeEnvironment(t *testing.T) {
	s, st, dir := uninitialized(t, map[string]string{"HUNTDECK_PASSWORD": password}, nil)
	if _, err := s.Config(context.Background()); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Config error=%v", err)
	}
	if _, _, err := s.Source(context.Background()); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Source error=%v", err)
	}
	state, err := st.AppSettings(context.Background())
	if err != nil || state.Initialized || len(state.Values) != 0 {
		t.Fatal("read-only configuration changed storage")
	}
	if _, err = os.Stat(filepath.Join(dir, secretbox.KeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only lookup created a key")
	}
}

func TestInitializeMigratesExactlyOnceAndNeverRevivesEnvironment(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{"HUNTDECK_PASSWORD": password, "H1_USERNAME": "api-user", "H1_TOKEN_FILE": "/token", "H1_OTP": "JBSWY3DPEHPK3PXP", "BC_RATE": "invalid", "BC_PUBLIC_ONLY": "true", "HUNTDECK_AI_BASE_URL": "https://ai.example.com/v1", "HUNTDECK_AI_MODEL": "fixture-model", "HUNTDECK_AI_KEY_FILE": "/must-not-read"}
	s, st, dir := uninitialized(t, env, map[string][]byte{"/token": []byte("fixture-api-token\n")})
	legacy(t, s, st, map[string]string{"BC_RATE": "0.5", "BC_PUBLIC_ONLY": "", "HUNTDECK_AI_KEY": "fixture-saved-key", "H1_TOTP_SECRET": "", "HUNTDECK_LISTEN": "unrecognized-bootstrap-overlay"})
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password.Reveal() != password || cfg.HackerOne.Token.Reveal() != "fixture-api-token" || cfg.HackerOne.TOTPSecret != "" || cfg.Bugcrowd.PublicOnly || cfg.Bugcrowd.RatePerSecond != 0.5 || cfg.AIKey.Reveal() != "fixture-saved-key" || cfg.Listen != config.DefaultListen {
		t.Fatal("import changed effective configuration")
	}
	before, err := st.AppSettings(ctx)
	if err != nil || !before.Initialized || len(before.Legacy) != 0 {
		t.Fatal("import did not atomically consume old values")
	}
	for _, sealed := range before.Values {
		if !strings.HasPrefix(sealed, "v1:") || bytes.Contains([]byte(sealed), []byte(password)) {
			t.Fatal("application configuration was not encrypted")
		}
	}
	if _, err = os.Stat(filepath.Join(dir, secretbox.KeyFile)); err != nil {
		t.Fatal(err)
	}
	env["HUNTDECK_PASSWORD"] = "changed-environment-password"
	env["H1_TOKEN_FILE"] = "/gone"
	env["HUNTDECK_AI_BASE_URL"] = "not an endpoint"
	if err = s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := st.AppSettings(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("a repeated import changed application values or timestamps")
	}
	got, err := s.Config(ctx)
	if err != nil || got.Password != cfg.Password || got.AIBaseURL != cfg.AIBaseURL || got.HackerOne.Token != cfg.HackerOne.Token {
		t.Fatal("changed legacy environment reached initialized runtime")
	}
	if err = s.Save(ctx, map[string]*string{"HUNTDECK_PASSWORD": nil, "HUNTDECK_AI_KEY": ptr("")}); err != nil {
		t.Fatal(err)
	}
	got, err = s.Config(ctx)
	if err != nil || got.Password != "" || got.AIKey != "" {
		t.Fatal("reset or clear resurrected a legacy secret")
	}
	fields, err := s.Fields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range fields {
		if field.From == FromEnv || field.EnvSet {
			t.Fatal("initialized field still describes an environment source")
		}
		if field.Secret() && field.Value != "" {
			t.Fatal("secret value is exposed to UI")
		}
	}
	if at, err := s.UpdatedAt(ctx); err != nil || at.IsZero() {
		t.Fatal("configuration update time is unavailable")
	}
}

func TestInitializeKeepsPreferenceOwnersAndBrowserTimezone(t *testing.T) {
	ctx := context.Background()
	s, st, _ := uninitialized(t, map[string]string{"HUNTDECK_TIMEZONE": "America/New_York", "H1_QUICK_INTERVAL": "invalid-ignored", "H1_FULL_INTERVAL": "1m", "BC_QUICK_INTERVAL": "45m", "BC_FULL_INTERVAL": "12h"}, nil)
	existing := `{"enabled":false,"quick":"30m","full":"1d"}`
	if err := st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.PutSetting(ctx, store.TimezoneSetting, "Asia/Shanghai"); err != nil {
			return err
		}
		return tx.PutSetting(ctx, "platform.hackerone", existing)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Timezone != "Asia/Shanghai" || cfg.ChromeTimezone != "America/New_York" {
		t.Fatal("display preference changed the login browser's effective timezone")
	}
	state, err := st.AppSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if state.Preferences["platform.hackerone"] != existing {
		t.Fatal("import overwrote the saved disabled schedule")
	}
	var bc scheduleValue
	if err = json.Unmarshal([]byte(state.Preferences["platform.bugcrowd"]), &bc); err != nil || bc.Quick != "45m0s" || bc.Full != "12h0m0s" || !bc.Enabled {
		t.Fatal("legacy intervals were not imported into the existing owner")
	}
	for name := range state.Values {
		if preferenceOwned(name) {
			t.Fatalf("preference has two owners: %s", name)
		}
	}
	if err = s.Save(ctx, map[string]*string{"H1_QUICK_INTERVAL": nil, "HUNTDECK_TIMEZONE": nil}); err != nil {
		t.Fatal(err)
	}
	state, err = st.AppSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var h1 scheduleValue
	if err = json.Unmarshal([]byte(state.Preferences["platform.hackerone"]), &h1); err != nil || h1.Enabled || h1.Quick != "15m0s" || h1.Full != "24h0m0s" {
		t.Fatal("reset lost the disabled state or restored legacy intervals")
	}
	cfg, err = s.Config(ctx)
	if err != nil || cfg.Timezone != config.DefaultTimezone || cfg.ChromeTimezone != "America/New_York" {
		t.Fatal("timezone reset did not restore product defaults safely")
	}
}

func TestInitializeFailuresLeaveLegacyAndMarkerUntouched(t *testing.T) {
	for _, kind := range []string{"file-conflict", "file-missing", "lost-key", "bad-ciphertext", "invalid-config"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			env := map[string]string{"HUNTDECK_PASSWORD": password}
			s, st, _ := uninitialized(t, env, nil)
			legacy(t, s, st, map[string]string{"BC_PUBLIC_ONLY": "true"})
			switch kind {
			case "file-conflict":
				env["H1_TOKEN"] = "value"
				env["H1_TOKEN_FILE"] = "/sensitive-location"
			case "file-missing":
				env["H1_TOKEN_FILE"] = "/sensitive-location"
			case "lost-key":
				if err := os.Remove(s.keyPath); err != nil {
					t.Fatal(err)
				}
			case "bad-ciphertext":
				if err := st.Write(ctx, func(tx *store.Tx) error { return tx.PutSetting(ctx, prefix+"BC_PUBLIC_ONLY", "damaged") }); err != nil {
					t.Fatal(err)
				}
			case "invalid-config":
				env["HUNTDECK_AI_BASE_URL"] = "https://u:sensitive-location@ai.example.com/v1"
				env["HUNTDECK_AI_MODEL"] = "fixture"
			}
			before, err := st.AppSettings(ctx)
			if err != nil {
				t.Fatal(err)
			}
			err = s.Initialize(ctx)
			if err == nil || strings.Contains(err.Error(), "sensitive-location") {
				t.Fatal("import did not fail without disclosing input")
			}
			after, readErr := st.AppSettings(ctx)
			if readErr != nil || !reflect.DeepEqual(before, after) || after.Initialized {
				t.Fatal("failed import changed values or initialized marker")
			}
			if kind == "lost-key" {
				if _, err = os.Stat(s.keyPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("missing legacy key was replaced")
				}
			}
		})
	}
}

func TestApplicationSettingsAreExcludedFromSeeds(t *testing.T) {
	ctx := context.Background()
	s, st, _ := uninitialized(t, map[string]string{"HUNTDECK_PASSWORD": password}, nil)
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "seed.db")
	if _, err = st.ExportSeed(ctx, path, migrations, store.SeedOptions{}); err != nil {
		t.Fatal(err)
	}
	seed, err := db.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seed.Close() }()
	state, err := store.New(seed, time.Now).AppSettings(ctx)
	if err != nil || state.Initialized || len(state.Values) != 0 {
		t.Fatal("seed exported application secrets or their initialization state")
	}
}

func TestReadOnlyImportAllowsInstanceSettingsAndRefusesPrivateFeatures(t *testing.T) {
	for _, entry := range []struct {
		name  string
		env   map[string]string
		allow bool
	}{
		{"instance", map[string]string{"HUNTDECK_PASSWORD": password, "HUNTDECK_LANGUAGE": "zh", "HUNTDECK_ALLOWED_HOSTS": "demo.example.com", "HUNTDECK_TIMEZONE": "Asia/Shanghai"}, true},
		{"credentials", map[string]string{"BC_EMAIL": "hunter@example.com", "BC_PASSWORD": "fixture-password"}, false},
		{"model", map[string]string{"HUNTDECK_AI_BASE_URL": "https://ai.example.com/v1", "HUNTDECK_AI_MODEL": "fixture"}, false},
		{"scanner", map[string]string{"HUNTDECK_SCAN_URL": "https://scanner.example.com/mcp"}, false},
	} {
		t.Run(entry.name, func(t *testing.T) {
			entry.env["HUNTDECK_READ_ONLY"] = "true"
			s, st, _ := uninitialized(t, entry.env, nil)
			err := s.Initialize(context.Background())
			if (err == nil) != entry.allow {
				t.Fatalf("import allowed=%v, error=%v", entry.allow, err)
			}
			if entry.allow {
				cfg, err := s.Config(context.Background())
				if err != nil || !cfg.ReadOnly || cfg.Password.Reveal() != password {
					t.Fatal("public instance lost its access gate")
				}
				if err = st.CheckPublicAppSettings(context.Background()); err != nil {
					t.Fatal(err)
				}
			} else {
				state, _ := st.AppSettings(context.Background())
				if state.Initialized {
					t.Fatal("private feature import marked itself complete")
				}
			}
		})
	}
}

func TestInitializeCannotReplaceAnEncryptedNotificationKey(t *testing.T) {
	ctx := context.Background()
	s, st, _ := uninitialized(t, map[string]string{"HUNTDECK_PASSWORD": password}, nil)
	if _, err := st.SaveNotifyChannel(ctx, store.NotifyChannel{Name: "fixture", Kind: store.NotifyWebhook, Config: `{"url":"https://notify.example.com/fixture"}`, Rules: `{}`}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.keyPath); err != nil {
		t.Fatal(err)
	}
	if err := s.Initialize(ctx); !errors.Is(err, secretbox.ErrNoKey) {
		t.Fatalf("missing shared notification key was not refused: %v", err)
	}
	if _, err := os.Stat(s.keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("core initialization replaced the notification key")
	}
	state, err := st.AppSettings(ctx)
	if err != nil || state.Initialized || !state.EncryptedSecrets {
		t.Fatal("failed shared-key import changed initialization state")
	}
}

func TestReadOnlyImportDoesNotDiscardDormantPrivateCredentials(t *testing.T) {
	for _, key := range []string{"H1_TOTP_SECRET", "HUNTDECK_JEV_KEY", "HUNTDECK_POJIA_KEY", "HUNTDECK_SCAN_KEY"} {
		t.Run(key, func(t *testing.T) {
			ctx := context.Background()
			s, st, _ := uninitialized(t, map[string]string{"HUNTDECK_READ_ONLY": "true", key: "fixture-private-value"}, nil)
			if err := s.Initialize(ctx); err == nil {
				t.Fatal("read-only import silently discarded a nonempty private credential")
			}
			state, err := st.AppSettings(ctx)
			if err != nil || state.Initialized {
				t.Fatal("rejected private input committed an initialization marker")
			}
		})
	}
}

func TestBatchMigrationKeepsEffectiveValueAndNewEditsAreValidated(t *testing.T) {
	ctx := context.Background()
	s, st, _ := uninitialized(t, map[string]string{"HUNTDECK_SCAN_READ_BATCH": "1000"}, nil)
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Config(ctx)
	if err != nil || cfg.ScanReadBatch != 100 {
		t.Fatal("legacy batch limit changed on import")
	}
	fields, err := s.Fields(ctx)
	if err != nil || field(t, fields, "HUNTDECK_SCAN_READ_BATCH").Value != "100" {
		t.Fatal("the settings page does not show the effective imported limit")
	}
	before, err := st.AppSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"invalid", "0", "101"} {
		if err = s.Save(ctx, map[string]*string{"HUNTDECK_SCAN_READ_BATCH": ptr(bad)}); err == nil {
			t.Fatal("invalid batch edit was accepted")
		}
	}
	after, err := st.AppSettings(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("rejected edit changed stored configuration")
	}
}

func TestCorruptFieldCanBeReenteredWithItsOriginalKey(t *testing.T) {
	ctx := context.Background()
	s, st, _ := uninitialized(t, map[string]string{"HUNTDECK_PASSWORD": password}, nil)
	if err := s.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateAppSettings(ctx, func(store.AppSettingsSnapshot) (store.AppSettingsUpdate, error) {
		damaged := "damaged-ciphertext"
		return store.AppSettingsUpdate{Values: map[string]*string{"HUNTDECK_PASSWORD": &damaged}}, nil
	}); err != nil {
		t.Fatal(err)
	}
	fields, err := s.Fields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	broken := field(t, fields, "HUNTDECK_PASSWORD")
	if !broken.Unreadable || broken.KeyUnavailable {
		t.Fatal("a damaged value was confused with an unreadable key file")
	}
	if _, err = s.Config(ctx); err == nil {
		t.Fatal("damaged gate password yielded an unprotected runtime")
	}
	if err = s.Save(ctx, map[string]*string{"HUNTDECK_PASSWORD": ptr(password)}); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Config(ctx)
	if err != nil || cfg.Password.Reveal() != password {
		t.Fatal("explicit reentry did not repair the damaged field")
	}
}
