package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/mdpsec/huntdeck/internal/secretbox"
)

// The column has its own envelope: legacy values are JSON, while the payload
// inside a sealed envelope belongs to secretbox's versioned format.
const notifySealedPrefix = "sealed:"
const notifyRewritePending = "notifications.secrets.rewrite_pending"

func notifySecretName(id int64, kind string) string {
	return fmt.Sprintf("notification.channel.%d.%s", id, kind)
}

// notificationKeyPath uses the actual database location, including read-only
// stores opened by CLI tools. It never depends on credentials in the environment.
func (s *Store) notificationKeyPath(ctx context.Context) (string, error) {
	rows, err := s.db.R.QueryContext(ctx, "PRAGMA database_list")
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int
		var name, path string
		if err := rows.Scan(&seq, &name, &path); err != nil {
			return "", err
		}
		if name == "main" && path != "" {
			return filepath.Join(filepath.Dir(path), secretbox.KeyFile), nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return "", errors.New("notification settings require a persistent database")
}

func (s *Store) notificationReadBox(ctx context.Context) (*secretbox.Box, error) {
	keyPath, err := s.notificationKeyPath(ctx)
	if err != nil {
		return nil, err
	}
	// A missing, malformed or inaccessible key leaves channel metadata usable
	// by the repair UI. It never authorizes creating a replacement key.
	box, _ := secretbox.Load(keyPath)
	return box, nil
}

// channelBoxForWrite only creates a first key when no existing ciphertext
// depends on a missing one. A missing key must never turn a new channel into
// an accidental replacement key for the rest of the install.
func channelBoxForWrite(ctx context.Context, tx *sql.Tx, keyPath string) (*secretbox.Box, error) {
	box, err := secretbox.Load(keyPath)
	if !errors.Is(err, secretbox.ErrNoKey) {
		return box, err
	}
	protected, err := channelKeyInUse(ctx, tx)
	if err != nil {
		return nil, err
	}
	if protected {
		return nil, fmt.Errorf("notification settings: existing encrypted data needs its original key: %w", secretbox.ErrNoKey)
	}
	return secretbox.LoadOrCreate(keyPath)
}

type secretPresenceReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// HasEncryptedSecrets lets first-use key initialization consider every owner of
// secret.key. The app_settings initialization marker is not encrypted data.
func (s *Store) HasEncryptedSecrets(ctx context.Context) (bool, error) {
	return channelKeyInUse(ctx, s.db.R)
}

func channelKeyInUse(ctx context.Context, tx secretPresenceReader) (bool, error) {
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM settings WHERE key LIKE 'env.%')`).Scan(&exists); err != nil || exists {
		return exists, err
	}
	// app_settings is introduced by the same upgrade. Keep this check usable
	// while opening an older database for its one-time notification migration.
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='app_settings')`).Scan(&exists); err != nil {
		return false, err
	}
	if exists {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM app_settings WHERE key <> ?)`, AppSettingsMarker).Scan(&exists); err != nil || exists {
			return exists, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT config FROM notify_channels`)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		if strings.HasPrefix(raw, notifySealedPrefix) || raw != "" && !json.Valid([]byte(raw)) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func sealNotifyConfig(box *secretbox.Box, id int64, kind, config string) (string, error) {
	sealed, err := box.Seal(notifySecretName(id, kind), config)
	if err != nil {
		return "", err
	}
	return notifySealedPrefix + sealed, nil
}

func openNotifyConfig(c NotifyChannel, box *secretbox.Box) NotifyChannel {
	sealed, encrypted := strings.CutPrefix(c.Config, notifySealedPrefix)
	if box != nil && encrypted {
		if plain, err := box.Open(notifySecretName(c.ID, c.Kind), sealed); err == nil && (plain == "" || json.Valid([]byte(plain))) {
			c.Config = plain
			return c
		}
	}
	// Keep metadata available for repair, without treating an unreadable
	// connection as a blank-but-working one or exposing its stored bytes.
	c.Config, c.ConfigUnreadable = "", true
	return c
}

// MigrateChannelSecrets seals legacy channel configurations in one transaction.
// Existing encrypted rows and delivery metadata are unchanged. Call it after
// application settings/key initialization and before starting the notifier.
func (s *Store) MigrateChannelSecrets(ctx context.Context, dataDir string) error {
	keyPath, err := s.notificationKeyPath(ctx)
	if err != nil {
		return err
	}
	if dataDir != "" {
		actual, err := filepath.EvalSymlinks(filepath.Dir(keyPath))
		if err != nil {
			return err
		}
		expected, err := filepath.EvalSymlinks(dataDir)
		if err != nil {
			return err
		}
		actual, err = filepath.Abs(actual)
		if err != nil {
			return err
		}
		expected, err = filepath.Abs(expected)
		if err != nil {
			return err
		}
		if actual != expected {
			return errors.New("notification settings directory does not match the database")
		}
	}
	rewrite := false
	err = s.Write(ctx, func(tx *Tx) error {
		var pending string
		err := tx.tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, notifyRewritePending).Scan(&pending)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		rewrite = pending == "1"
		rows, err := tx.tx.QueryContext(ctx, `SELECT id, kind, config FROM notify_channels ORDER BY id`)
		if err != nil {
			return err
		}
		var channels []NotifyChannel
		for rows.Next() {
			var c NotifyChannel
			if err := rows.Scan(&c.ID, &c.Kind, &c.Config); err != nil {
				_ = rows.Close()
				return err
			}
			if !strings.HasPrefix(c.Config, notifySealedPrefix) {
				channels = append(channels, c)
			}
		}
		err = errors.Join(rows.Err(), rows.Close())
		if err != nil || len(channels) == 0 {
			return err
		}
		box, err := channelBoxForWrite(ctx, tx.tx, keyPath)
		if err != nil {
			return err
		}
		// Overwriting a column alone can leave its former bytes on freed SQLite
		// pages. Wipe freed cells for this migration, then retire the old WAL.
		var secureDelete int
		if err := tx.tx.QueryRowContext(ctx, `PRAGMA secure_delete`).Scan(&secureDelete); err != nil {
			return err
		}
		if _, err := tx.tx.ExecContext(ctx, `PRAGMA secure_delete=ON`); err != nil {
			return err
		}
		defer func() {
			switch secureDelete {
			case 0:
				_, _ = tx.tx.ExecContext(context.WithoutCancel(ctx), `PRAGMA secure_delete=OFF`)
			case 2:
				_, _ = tx.tx.ExecContext(context.WithoutCancel(ctx), `PRAGMA secure_delete=FAST`)
			}
		}()
		for _, c := range channels {
			sealed, err := sealNotifyConfig(box, c.ID, c.Kind, c.Config)
			if err != nil {
				return err
			}
			if _, err := tx.tx.ExecContext(ctx, `UPDATE notify_channels SET config=? WHERE id=?`, sealed, c.ID); err != nil {
				return err
			}
		}
		rewrite = true
		return tx.PutSetting(ctx, notifyRewritePending, "1")
	})
	if err != nil || !rewrite {
		return err
	}
	// CheckpointWAL is intentionally best effort for normal operation. This
	// upgrade must observe busy readers so old plaintext journal frames cannot
	// silently survive a reported successful migration.
	var busy, frames, checkpointed int
	if err := s.db.W.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &checkpointed); err != nil {
		return fmt.Errorf("notification migration journal cleanup: %w", err)
	}
	if busy != 0 {
		return errors.New("notification migration is waiting for database readers before clearing its legacy journal")
	}
	return s.Write(ctx, func(tx *Tx) error { return tx.DeleteSetting(ctx, notifyRewritePending) })
}
