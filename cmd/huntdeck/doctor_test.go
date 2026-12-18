package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// doctor says a healthy data directory is healthy, and names the problems it
// finds in a broken one.
func TestDoctorCmd(t *testing.T) {
	dir := t.TempDir()
	makeInstall(t, dir)
	var out, errOut strings.Builder
	if code := doctorCmd([]string{"--data", dir}, &out, &errOut); code != 0 {
		t.Fatalf("doctor on a healthy install: %d\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"is writable", "up to date", "secret.key is present", "free of"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if code := doctorCmd([]string{"--data", filepath.Join(dir, "nope")}, &out, &errOut); code != 1 {
		t.Errorf("doctor on a missing directory = %d", code)
	}
	if !strings.Contains(out.String(), "there is no") {
		t.Errorf("the report doesn't name the missing directory:\n%s", out.String())
	}

	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, "INSERT INTO schema_migrations (version, name, applied_at) VALUES (999, 'future', '2026-01-01T00:00:00Z')"); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	out.Reset()
	if code := doctorCmd([]string{"--data", dir}, &out, &errOut); code != 1 || !strings.Contains(out.String(), "newer") {
		t.Errorf("doctor on a newer schema = %d:\n%s", code, out.String())
	}
}

// A corrupt database is reported, not blessed: doctor is the first thing run
// when something is off, so it must not say "no problems found" over damage.
func TestDoctorReportsCorruption(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "huntdeck.db")
	ctx := context.Background()
	d, err := db.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	if _, err := d.Migrate(ctx, migs, dir, log); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()

	// Corrupt a page in the middle of the file.
	f, err := os.OpenFile(dbPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("not a sqlite page at all"), 4096); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	var out, errOut bytes.Buffer
	code := doctorCmd([]string{"-data", dir}, &out, &errOut)
	if code == 0 {
		t.Errorf("doctor passed a corrupted database:\n%s", out.String())
	}
}

// --short is for the cron job that should stay quiet until something is wrong:
// every ok line is dropped, the failures and warnings are not, and the summary
// still says how many.
func TestDoctorShortSpeaksOnlyWhenSomethingIsWrong(t *testing.T) {
	dir := t.TempDir()
	makeInstall(t, dir)
	var out, errOut strings.Builder
	if code := doctorCmd([]string{"--data", dir, "--short"}, &out, &errOut); code != 0 {
		t.Fatalf("doctor --short on a healthy install: %d\n%s%s", code, out.String(), errOut.String())
	}
	if strings.Contains(out.String(), "  ok    ") {
		t.Errorf("--short printed ok lines:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "warning(s)") && !strings.Contains(out.String(), "no failures") {
		t.Errorf("--short dropped the summary too:\n%s", out.String())
	}

	// A broken install still speaks.
	out.Reset()
	if code := doctorCmd([]string{"--data", filepath.Join(dir, "nope"), "--short"}, &out, &errOut); code != 1 {
		t.Errorf("doctor --short on a missing directory = %d", code)
	}
	if !strings.Contains(out.String(), "there is no") {
		t.Errorf("--short hid the failure:\n%s", out.String())
	}
}

func TestDoctorCountsDistinctSessionPlatforms(t *testing.T) {
	dir := t.TempDir()
	makeInstall(t, dir)
	sessDir := filepath.Join(dir, "sessions")
	for _, name := range []string{
		"hackerone.json", "hackerone-account", "hackerone-login.json",
		"yeswehack-token", "yeswehack-account", "yeswehack-login.json",
		"bugcrowd.json", "bugcrowd-account",
	} {
		if err := os.WriteFile(filepath.Join(sessDir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var out, errOut strings.Builder
	if code := doctorCmd([]string{"--data", dir}, &out, &errOut); code != 0 {
		t.Fatalf("doctorCmd: %d\n%s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "sessions for 3 platform(s)") {
		t.Errorf("expected distinct count 3, got:\n%s", out.String())
	}
}

func TestDoctorCheckWebLoginsRenewalAndTokenSize(t *testing.T) {
	dir := t.TempDir()
	makeInstall(t, dir)
	if err := os.Remove(filepath.Join(dir, "secret.key")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(dir, "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	s := store.New(d, time.Now)
	source := config.Source{
		LookupEnv: func(key string) (string, bool) {
			switch key {
			case "HUNTDECK_SEED_URL":
				return "off", true
			case "YWH_EMAIL":
				return "hunter@example.com", true
			case "YWH_PASSWORD":
				return "fixture-pw", true
			case "H1_EMAIL":
				return "hunter@example.com", true
			case "H1_PASSWORD":
				return "fixture-pw", true
			}
			return "", false
		},
		ReadFile: os.ReadFile,
	}
	if err := overrides.New(s, dir, source).Initialize(ctx); err != nil {
		t.Fatal(err)
	}

	sessDir := filepath.Join(dir, "sessions")
	now := time.Now().UTC()
	// Superseded failure: last_renewal is after last_failure -> treated as cleared.
	ywhLogin := fmt.Sprintf(`{"last_failure":%q,"error":"stale token error","last_renewal":%q}`,
		now.Add(-2*time.Hour).Format(time.RFC3339), now.Add(-1*time.Hour).Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(sessDir, "yeswehack-login.json"), []byte(ywhLogin), 0o600); err != nil {
		t.Fatal(err)
	}
	// Active failure on hackerone where last_failure is after last_browser_login.
	h1Login := fmt.Sprintf(`{"last_failure":%q,"error":"still failing","last_browser_login":%q}`,
		now.Add(-1*time.Hour).Format(time.RFC3339), now.Add(-2*time.Hour).Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(sessDir, "hackerone-login.json"), []byte(h1Login), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "hackerone.json"), []byte(strings.Repeat("x", 150)), 0o600); err != nil {
		t.Fatal(err)
	}

	var oks, warns strings.Builder
	okFn := func(f string, a ...any) { fmt.Fprintf(&oks, f+"\n", a...) }
	warnFn := func(f string, a ...any) { fmt.Fprintf(&warns, f+"\n", a...) }
	checkWebLogins(ctx, s, dir, okFn, warnFn)

	if !strings.Contains(oks.String(), "web login yeswehack: no failure recorded") {
		t.Errorf("expected superseded yeswehack failure cleared, oks=%q warns=%q", oks.String(), warns.String())
	}
	if !strings.Contains(warns.String(), "web login hackerone: last attempt failed") {
		t.Errorf("expected active hackerone failure warning, warns=%q", warns.String())
	}

	// Now make yeswehack failure active, and check *-token size handling.
	ywhActive := fmt.Sprintf(`{"last_failure":%q,"error":"renewal failed","last_renewal":%q}`,
		now.Add(-30*time.Minute).Format(time.RFC3339), now.Add(-2*time.Hour).Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(sessDir, "yeswehack-login.json"), []byte(ywhActive), 0o600); err != nil {
		t.Fatal(err)
	}
	// Large yeswehack-token (>= 100 bytes) without yeswehack.json -> does NOT report "no saved session".
	if err := os.WriteFile(filepath.Join(sessDir, "yeswehack-token"), []byte(strings.Repeat("t", 120)), 0o600); err != nil {
		t.Fatal(err)
	}
	oks.Reset()
	warns.Reset()
	checkWebLogins(ctx, s, dir, okFn, warnFn)
	if !strings.Contains(warns.String(), "web login yeswehack: last attempt failed") || strings.Contains(warns.String(), "no saved session") {
		t.Errorf("expected yeswehack-token >= 100 bytes to count as saved session, warns=%q", warns.String())
	}

	// Small yeswehack-token (12 bytes) -> reports "no saved session (12 bytes)".
	if err := os.WriteFile(filepath.Join(sessDir, "yeswehack-token"), []byte("short-token!"), 0o600); err != nil {
		t.Fatal(err)
	}
	warns.Reset()
	checkWebLogins(ctx, s, dir, okFn, warnFn)
	if !strings.Contains(warns.String(), "web login yeswehack: no saved session (12 bytes)") {
		t.Errorf("expected yeswehack-token 12 bytes to report no saved session, warns=%q", warns.String())
	}
}

func TestDoctorFreshnessNamesOldestPlatform(t *testing.T) {
	runCase := func(t *testing.T, oldestAge time.Duration, wantSubstr string) {
		t.Helper()
		dir := t.TempDir()
		makeInstall(t, dir)
		ctx := context.Background()
		dbPath := filepath.Join(dir, "huntdeck.db")
		d, err := db.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()

		now := time.Now().UTC()
		seedPlatform := func(plat, handle string, at time.Time) {
			st := store.New(d, func() time.Time { return at })
			if err := st.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.UpsertProgram(ctx, plat, platform.Program{Handle: handle, Name: handle, State: platform.StateOpen})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			id, err := st.StartRun(ctx, plat, "full", "manual", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if err := st.FinishRun(ctx, store.Run{ID: id, Status: store.RunOK}); err != nil {
				t.Fatal(err)
			}
		}
		seedPlatform("hackerone", "h1-prog", now.Add(-2*time.Hour))
		seedPlatform("intigriti", "ig-prog", now.Add(-oldestAge))

		var oks, warns, bads strings.Builder
		doctorFreshness(ctx, dbPath,
			func(f string, a ...any) { fmt.Fprintf(&oks, f+"\n", a...) },
			func(f string, a ...any) { fmt.Fprintf(&warns, f+"\n", a...) },
			func(f string, a ...any) { fmt.Fprintf(&bads, f+"\n", a...) },
		)
		if !strings.Contains(warns.String(), wantSubstr) {
			t.Errorf("freshness warns = %q, want %q", warns.String(), wantSubstr)
		}
	}

	runCase(t, 30*time.Hour, "the oldest platform was read 30h ago (intigriti): are polls running?")
	runCase(t, 10*time.Hour, "the oldest platform was read 10h ago (intigriti)")
}
