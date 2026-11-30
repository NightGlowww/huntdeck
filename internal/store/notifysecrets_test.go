package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/secretbox"
)

const fixtureNotifySecret = "fixture-notification-secret-7b4f9"

func notificationFixture() NotifyChannel {
	return NotifyChannel{Name: "Fixture channel", Kind: NotifyWebhook,
		Config: `{"url":"https://notify.example.com/hook","secret":"` + fixtureNotifySecret + `"}`,
		Rules:  `{"events":["invite"]}`, Enabled: true, Instant: true, DigestAt: "09:00"}
}

func legacyNotifyChannel(t *testing.T, s *Store, c NotifyChannel) int64 {
	t.Helper()
	var id int64
	err := s.Write(context.Background(), func(tx *Tx) error {
		r, err := tx.tx.ExecContext(context.Background(), `INSERT INTO notify_channels(name,kind,config,rules,enabled,instant,digest_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)`,
			c.Name, c.Kind, c.Config, c.Rules, c.Enabled, c.Instant, c.DigestAt, tx.now, tx.now)
		if err != nil {
			return err
		}
		id, err = r.LastInsertId()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func rawNotificationConfig(t *testing.T, s *Store, id int64) string {
	t.Helper()
	var raw string
	if err := s.db.R.QueryRowContext(context.Background(), `SELECT config FROM notify_channels WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func notificationKey(t *testing.T, s *Store) string {
	t.Helper()
	path, err := s.notificationKeyPath(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNotifySecretsRoundTripAndChannelBinding(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	c := notificationFixture()
	id, err := s.SaveNotifyChannel(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	first := rawNotificationConfig(t, s, id)
	if !strings.HasPrefix(first, notifySealedPrefix) || strings.Contains(first, fixtureNotifySecret) || strings.Contains(first, "notify.example.com") {
		t.Fatal("channel credentials were not sealed before storage")
	}
	loaded, err := New(s.db, nil).NotifyChannel(ctx, id)
	if err != nil || loaded.ConfigUnreadable || loaded.Config != c.Config {
		t.Fatal("a fresh store cannot use the saved channel")
	}
	c.ID, c.Name = id, "Updated name"
	if _, err := s.SaveNotifyChannel(ctx, c); err != nil {
		t.Fatal(err)
	}
	if rawNotificationConfig(t, s, id) == first {
		t.Fatal("saving again reused the ciphertext nonce")
	}
	c.ID, c.Name = 0, "Other channel"
	other, err := s.SaveNotifyChannel(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.W.ExecContext(ctx, `UPDATE notify_channels SET config=? WHERE id=?`, rawNotificationConfig(t, s, other), id); err != nil {
		t.Fatal(err)
	}
	all, err := s.NotifyChannels(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("a bad channel blocked the list: %v", err)
	}
	for _, row := range all {
		if row.ID == id && (!row.ConfigUnreadable || row.Config != "") {
			t.Fatal("moving ciphertext to another channel kept it usable or exposed its bytes")
		}
		if row.ID == other && (row.ConfigUnreadable || row.Config != c.Config) {
			t.Fatal("one corrupt channel disabled a healthy channel")
		}
	}
	if _, err := s.db.W.ExecContext(ctx, `UPDATE notify_channels SET kind='discord' WHERE id=?`, other); err != nil {
		t.Fatal(err)
	}
	loaded, err = s.NotifyChannel(ctx, other)
	if err != nil || !loaded.ConfigUnreadable || loaded.Config != "" {
		t.Fatal("changing channel kind accepted its old credential ciphertext")
	}
}

func TestNotifySecretsMigrateLegacyPreservesDataAndRetiresPlaintext(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 1, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	c := notificationFixture()
	// Overflow pages make stale bytes observable, rather than trusting only
	// the newly updated SQL column.
	c.Config = strings.TrimSuffix(c.Config, "}") + `,"note":"` + strings.Repeat(fixtureNotifySecret, 2000) + `"}`
	id := legacyNotifyChannel(t, s, c)
	if _, err := s.db.W.ExecContext(ctx, `PRAGMA secure_delete=OFF`); err != nil {
		t.Fatal(err)
	}
	if err := s.QueueOutboxAndPending(ctx, []OutboxMessage{{ChannelID: id, Kind: OutboxTest, Events: "[]"}}, []PendingEvent{{ChannelID: id, Event: "{}"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckpointWAL(ctx); err != nil {
		t.Fatal(err)
	}
	keyPath := notificationKey(t, s)
	dir := filepath.Dir(keyPath)
	dbPath := filepath.Join(dir, "test.db")
	before, err := os.ReadFile(dbPath)
	if err != nil || !bytes.Contains(before, []byte(fixtureNotifySecret)) {
		t.Fatal("legacy fixture did not actually put credentials on database pages")
	}
	if err := s.MigrateChannelSecrets(ctx, dir); err != nil {
		t.Fatal(err)
	}
	got, err := s.NotifyChannel(ctx, id)
	if err != nil || got.ConfigUnreadable || got.Config != c.Config || got.Name != c.Name || got.Rules != c.Rules ||
		!got.Enabled || !got.Instant || got.DigestAt != c.DigestAt || got.Pending != 1 || got.Queued != 1 ||
		!got.CreatedAt.Equal(now) || !got.UpdatedAt.Equal(now) {
		t.Fatalf("migration changed the channel or its delivery state: %v", err)
	}
	sealed := rawNotificationConfig(t, s, id)
	if err := s.MigrateChannelSecrets(ctx, dir); err != nil || rawNotificationConfig(t, s, id) != sealed {
		t.Fatalf("migration was not idempotent: %v", err)
	}
	for _, name := range []string{dbPath, dbPath + "-wal"} {
		body, err := os.ReadFile(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(fixtureNotifySecret)) {
			t.Fatal("a successful migration left legacy credentials on database or journal pages")
		}
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("the encryption key is not owner-only")
	}
}

func TestNotifySecretsMissingKeyNeverCreatesReplacement(t *testing.T) {
	for _, owner := range []string{"channel", "legacy-settings", "app-settings"} {
		t.Run(owner, func(t *testing.T) {
			ctx := context.Background()
			s := newTestStore(t, nil)
			keyPath := notificationKey(t, s)
			switch owner {
			case "channel":
				if _, err := s.SaveNotifyChannel(ctx, notificationFixture()); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(keyPath); err != nil {
					t.Fatal(err)
				}
			case "legacy-settings":
				if err := s.Write(ctx, func(tx *Tx) error { return tx.PutSetting(ctx, "env.BC_PASSWORD", "v1:fixture-ciphertext") }); err != nil {
					t.Fatal(err)
				}
			default:
				if _, err := s.db.W.ExecContext(ctx, `INSERT INTO app_settings(key,value,updated_at) VALUES('access.password','v1:fixture-ciphertext',?)`, ts(s.Now())); err != nil {
					t.Fatal(err)
				}
			}
			if inUse, err := s.HasEncryptedSecrets(ctx); err != nil || !inUse {
				t.Fatalf("existing key ownership was not detected: %v", err)
			}
			if _, err := s.SaveNotifyChannel(ctx, notificationFixture()); !errors.Is(err, secretbox.ErrNoKey) {
				t.Fatalf("missing original key was not refused: %v", err)
			}
			if _, err := os.Stat(keyPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("a replacement key was created over existing encrypted data")
			}
		})
	}
}

func TestNotifySecretsInitializationMarkerDoesNotOwnAKey(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	if _, err := s.db.W.ExecContext(ctx, `INSERT INTO app_settings(key,value,updated_at) VALUES(?,'1',?)`, AppSettingsMarker, ts(s.Now())); err != nil {
		t.Fatal(err)
	}
	if inUse, err := s.HasEncryptedSecrets(ctx); err != nil || inUse {
		t.Fatalf("an empty initialized app was treated as encrypted data: %v", err)
	}
	if _, err := s.SaveNotifyChannel(ctx, notificationFixture()); err != nil {
		t.Fatalf("a new app cannot configure its first notification: %v", err)
	}
}

func TestNotifySecretsMigrationFailurePreservesLegacyAndCanRetry(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	c := notificationFixture()
	id := legacyNotifyChannel(t, s, c)
	path := notificationKey(t, s)
	box, err := secretbox.LoadOrCreate(path)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("BC_PASSWORD", "fixture-legacy-password")
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Write(ctx, func(tx *Tx) error { return tx.PutSetting(ctx, "env.BC_PASSWORD", sealed) }); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateChannelSecrets(ctx, filepath.Dir(path)); !errors.Is(err, secretbox.ErrNoKey) {
		t.Fatalf("expected missing-key refusal, got %v", err)
	}
	if rawNotificationConfig(t, s, id) != c.Config {
		t.Fatal("failed migration overwrote its source data")
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateChannelSecrets(ctx, filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if got, err := s.NotifyChannel(ctx, id); err != nil || got.Config != c.Config || got.ConfigUnreadable {
		t.Fatalf("migration did not recover after the key was restored: %v", err)
	}
}

func TestNotifySecretsMigrationObservesBusyJournalAndRetries(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	id := legacyNotifyChannel(t, s, notificationFixture())
	reader, err := s.db.R.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback() }()
	var before string
	if err := reader.QueryRowContext(ctx, `SELECT config FROM notify_channels WHERE id=?`, id).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.W.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateChannelSecrets(ctx, ""); err == nil || !strings.Contains(err.Error(), "waiting for database readers") {
		t.Fatalf("a busy legacy journal was incorrectly reported clean: %v", err)
	}
	if !strings.HasPrefix(rawNotificationConfig(t, s, id), notifySealedPrefix) {
		t.Fatal("the committed encryption phase was lost")
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateChannelSecrets(ctx, ""); err != nil {
		t.Fatalf("journal cleanup did not resume: %v", err)
	}
	state, err := s.Settings(ctx, notifyRewritePending)
	if err != nil || state[notifyRewritePending] != "" {
		t.Fatalf("pending rewrite marker was not cleared: %v", err)
	}
}

func TestNotifySecretsStayOutOfSeeds(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)
	if _, err := s.SaveNotifyChannel(ctx, notificationFixture()); err != nil {
		t.Fatal(err)
	}
	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "seed.db")
	if _, err := s.ExportSeed(ctx, path, migrations, SeedOptions{}); err != nil {
		t.Fatal(err)
	}
	seed, err := db.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = seed.Close() }()
	var count int
	if err := seed.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_channels`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("notification setup leaked into a seed: %v", err)
	}
}
