package overrides

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

const password = "p#ss$word!-unique-7f3a"

func newSaved(t *testing.T, env map[string]string) (*Saved, *store.Store, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx, migs, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	st := store.New(d, nil)
	src := config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
	}
	saved := New(st, dir, src)
	if err := saved.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	return saved, st, dir
}

func ptr(s string) *string { return &s }

func field(t *testing.T, fs []FieldState, name string) FieldState {
	t.Helper()
	for _, f := range fs {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("no field %s", name)
	return FieldState{}
}

func TestSavedValuesTakePrecedenceAndStayEncrypted(t *testing.T) {
	ctx := context.Background()
	s, st, dir := newSaved(t, map[string]string{"BC_PUBLIC_ONLY": "true", "YWH_EMAIL": "env@example.com", "YWH_PASSWORD": "envpw"})

	cfg, err := s.Config(ctx)
	if err != nil || cfg.Bugcrowd.Email != "" || !cfg.Bugcrowd.PublicOnly {
		t.Fatalf("before saving: %+v, %v", cfg.Bugcrowd, err)
	}
	if _, err := os.Stat(filepath.Join(dir, secretbox.KeyFile)); err != nil {
		t.Fatal("initialization did not establish a settings key")
	}

	err = s.Save(ctx, map[string]*string{
		"BC_EMAIL": ptr("hunter@example.com"), "BC_PASSWORD": ptr(password), "BC_TOTP_SECRET": ptr("JBSWY3DPEHPK3PXP"),
		"BC_PUBLIC_ONLY": ptr(""), // cleared: the environment's true no longer counts
		"YWH_EMAIL":      ptr(""), "YWH_PASSWORD": ptr(""),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = s.Config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if b := cfg.Bugcrowd; b.Email != "hunter@example.com" || b.Password.Reveal() != password || b.PublicOnly {
		t.Errorf("Bugcrowd after saving: email %q, password right %v, public only %v", b.Email, b.Password.Reveal() == password, b.PublicOnly)
	}
	if cfg.YesWeHack.Enabled() {
		t.Error("YesWeHack's cleared login still counts")
	}

	// The database holds none of it in the clear, and a seed has none of it.
	state, err := st.AppSettings(ctx)
	if err != nil || !state.Initialized {
		t.Fatalf("application settings state: %v", err)
	}
	if legacy, err := st.Settings(ctx, prefix); err != nil || len(legacy) != 0 {
		t.Fatal("legacy configuration remains after import")
	}
	for k, v := range state.Values {
		if bytes.Contains([]byte(v), []byte("hunter@")) || bytes.Contains([]byte(v), []byte(password)) {
			t.Errorf("%s is stored in the clear", k)
		}
	}
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(t.TempDir(), "seed.db")
	if _, err := st.ExportSeed(ctx, seed, migs, store.SeedOptions{}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(seed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(prefix+"BC_")) {
		t.Error("the seed holds saved settings")
	}

	// Settings never gets a secret back.
	fs, err := s.Fields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pw := field(t, fs, "BC_PASSWORD"); pw.Value != "" || !pw.Set || pw.From != FromSaved {
		t.Errorf("BC_PASSWORD's state: %+v", pw)
	}
	if em := field(t, fs, "BC_EMAIL"); em.Value != "hunter@example.com" || em.From != FromSaved {
		t.Errorf("BC_EMAIL's state: %+v", em)
	}
	if po := field(t, fs, "BC_PUBLIC_ONLY"); po.Set || po.From != FromSaved || po.EnvSet {
		t.Errorf("BC_PUBLIC_ONLY's state: %+v", po)
	}
	if tok := field(t, fs, "IT_TOKEN"); tok.Set || tok.From != FromNone {
		t.Errorf("IT_TOKEN's state: %+v", tok)
	}
	if aj := field(t, fs, "VB_AUTO_JOIN"); aj.Set || aj.From != FromNone || !aj.On() {
		t.Errorf("VB_AUTO_JOIN's default state: %+v (want On() == true)", aj)
	}

	// Reset restores product defaults without resurrecting the environment.
	if err := s.Save(ctx, map[string]*string{"YWH_EMAIL": nil, "YWH_PASSWORD": nil}); err != nil {
		t.Fatal(err)
	}
	if cfg, _ := s.Config(ctx); cfg.YesWeHack.Email != "" {
		t.Error("reset resurrected an environment credential")
	}
}

func TestSaveRefusesAnInvalidConfiguration(t *testing.T) {
	ctx := context.Background()
	s, st, _ := newSaved(t, nil)
	for _, change := range []map[string]*string{
		{"BC_EMAIL": ptr("hunter@example.com")},      // no password
		{"BC_RATE": ptr("50")},                       // out of range
		{"HUNTDECK_PROXY": ptr("ftp://" + password)}, // not a proxy URL
	} {
		err := s.Save(ctx, change)
		var invalid ValidationError
		if !errors.As(err, &invalid) {
			t.Errorf("Save(%v) = %v, want a ValidationError", change, err)
		}
		if err != nil && bytes.Contains([]byte(err.Error()), []byte(password)) {
			t.Errorf("the error shows the value: %v", err)
		}
	}
	if err := s.Save(ctx, map[string]*string{"HUNTDECK_LISTEN": ptr(":1")}); err == nil {
		t.Error("a setting that isn't editable was saved")
	}
	if raw, _ := st.Settings(ctx, prefix); len(raw) != 0 {
		t.Errorf("refused changes were stored: %d rows", len(raw))
	}
}

// A missing key is a recoverable storage error, never a reason to replace it
// or silently fall back to environment/default credentials.
func TestLostKey(t *testing.T) {
	ctx := context.Background()
	s, _, dir := newSaved(t, map[string]string{"BC_PUBLIC_ONLY": "true"})
	if err := s.Save(ctx, map[string]*string{"BC_RATE": ptr("0.5"), "HUNTDECK_PASSWORD": ptr(password)}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, secretbox.KeyFile)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, unreadable, err := s.Source(ctx); err == nil || len(unreadable) == 0 {
		t.Fatal("lost key produced a usable runtime source")
	}
	if cfg, err := s.Config(ctx); err == nil || cfg.Password != "" {
		t.Fatal("lost key did not refuse runtime configuration")
	}
	fs, err := s.Fields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !field(t, fs, "BC_RATE").Unreadable || !field(t, fs, "HUNTDECK_PASSWORD").Unreadable || !field(t, fs, "HUNTDECK_PASSWORD").KeyUnavailable {
		t.Fatal("fields hide the key failure")
	}
	if err = s.Save(ctx, map[string]*string{"BC_RATE": ptr("0.7")}); err == nil {
		t.Fatal("saving recreated a lost key")
	}
	if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a replacement key was created")
	}
	if err = os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Config(ctx)
	if err != nil || cfg.Bugcrowd.RatePerSecond != 0.5 || cfg.Password.Reveal() != password {
		t.Fatal("restoring the original key did not recover unchanged values")
	}
}

// A saved value hides the variable's NAME_FILE and aliases, rather than
// clashing with them.
func TestOverlayHidesFilesAndAliases(t *testing.T) {
	env := map[string]string{"BC_PASSWORD_FILE": "/run/secrets/bc", "BC_EMAIL": "a@example.com", "H1_OTP": "JBSWY3DPEHPK3PXP"}
	src := config.Source{
		LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		ReadFile:  func(string) ([]byte, error) { return []byte("from-file\n"), nil },
	}
	if v, ok := src.Lookup(mustField(t, "BC_PASSWORD")); !ok || v != "from-file" {
		t.Errorf("Lookup through the file = %q, %v", v, ok)
	}
	if v, ok := src.Lookup(mustField(t, "H1_TOTP_SECRET")); !ok || v != "JBSWY3DPEHPK3PXP" {
		t.Errorf("Lookup through the alias = %q, %v", v, ok)
	}
	cfg, err := config.Load(src.Overlay(map[string]string{"BC_PASSWORD": "saved", "H1_TOTP_SECRET": ""}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Bugcrowd.Password.Reveal() != "saved" || cfg.HackerOne.TOTPSecret != "" {
		t.Errorf("password %v, H1 TOTP set %v", cfg.Bugcrowd.Password.Reveal() == "saved", cfg.HackerOne.TOTPSecret != "")
	}
}

func mustField(t *testing.T, name string) config.Field {
	t.Helper()
	f, ok := config.EditableField(name)
	if !ok {
		t.Fatalf("%s isn't editable", name)
	}
	return f
}

func TestFieldStateFromOnePassword(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newSaved(t, nil)
	if err := s.Save(ctx, map[string]*string{
		"HUNTDECK_1PASSWORD_TOKEN": ptr("ops_fake_token"),
		"IH_API_KEY":               ptr("op://v1/i1/api-key"),
		"BC_EMAIL":                 ptr("hunter@example.com"),
		"BC_PASSWORD":              ptr("op://v1/i2/password"),
	}); err != nil {
		t.Fatal(err)
	}
	fs, err := s.Fields(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ih := field(t, fs, "IH_API_KEY")
	if !ih.Set || !ih.FromOnePassword || ih.Value != "" {
		t.Errorf("IH_API_KEY state = %+v, want Set=true FromOnePassword=true Value=\"\"", ih)
	}
	bcEmail := field(t, fs, "BC_EMAIL")
	if !bcEmail.Set || bcEmail.FromOnePassword {
		t.Errorf("BC_EMAIL state = %+v, want Set=true FromOnePassword=false", bcEmail)
	}
	bcPW := field(t, fs, "BC_PASSWORD")
	if !bcPW.Set || !bcPW.FromOnePassword || bcPW.Value != "" {
		t.Errorf("BC_PASSWORD state = %+v, want Set=true FromOnePassword=true Value=\"\"", bcPW)
	}
}
