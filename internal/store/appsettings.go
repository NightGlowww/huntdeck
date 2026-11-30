package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
)

// AppSettingsMarker is non-secret metadata in the same atomic import as values.
const AppSettingsMarker = "__initialized__"

// AppSettingsSnapshot keeps values and their initialization state in one view.
// Values and Legacy contain sealed ciphertext, never decoded secrets.
type AppSettingsSnapshot struct {
	EncryptedSecrets            bool // includes every secret.key owner in this same database view
	Present, Initialized        bool
	Values, Legacy, Preferences map[string]string
	Updated                     map[string]time.Time
	UpdatedAt                   time.Time
}

type appSettingsReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// AppSettings reads without creating a table, importing values or changing data.
// A schema predating app_settings is an explicit uninitialized state.
func (s *Store) AppSettings(ctx context.Context) (AppSettingsSnapshot, error) {
	tx, err := s.db.R.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AppSettingsSnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()
	state, err := readAppSettings(ctx, tx)
	if err != nil {
		return state, err
	}
	return state, tx.Commit()
}

func readAppSettings(ctx context.Context, r appSettingsReader) (AppSettingsSnapshot, error) {
	state := AppSettingsSnapshot{Values: map[string]string{}, Legacy: map[string]string{}, Preferences: map[string]string{}, Updated: map[string]time.Time{}}
	var present int
	if err := r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='app_settings'`).Scan(&present); err != nil {
		return state, err
	}
	state.Present = present == 1
	if state.Present {
		rows, err := r.QueryContext(ctx, `SELECT key,value,updated_at FROM app_settings`)
		if err != nil {
			return state, err
		}
		for rows.Next() {
			var key, value, at string
			if err = rows.Scan(&key, &value, &at); err != nil {
				_ = rows.Close()
				return state, err
			}
			updated, parseErr := time.Parse(time.RFC3339Nano, at)
			if parseErr != nil {
				_ = rows.Close()
				return state, errors.New("application setting has an invalid update time")
			}
			if updated.After(state.UpdatedAt) {
				state.UpdatedAt = updated
			}
			if key == AppSettingsMarker {
				if value != "1" {
					_ = rows.Close()
					return state, errors.New("application settings initialization marker is invalid")
				}
				state.Initialized = true
			} else {
				state.Values[key] = value
				state.Updated[key] = updated
			}
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return state, err
		}
		if !state.Initialized && len(state.Values) > 0 {
			return state, errors.New("application settings are present without their initialization marker")
		}
	}
	rows, err := r.QueryContext(ctx, `SELECT key,value FROM settings WHERE key GLOB 'env.*' OR key='display.timezone' OR key GLOB 'platform.*'`)
	if err != nil {
		return state, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key, value string
		if err = rows.Scan(&key, &value); err != nil {
			return state, err
		}
		if strings.HasPrefix(key, "env.") {
			state.Legacy[strings.TrimPrefix(key, "env.")] = value
		} else {
			state.Preferences[key] = value
		}
	}
	err = rows.Err()
	_ = rows.Close()
	if err != nil {
		return state, err
	}
	state.EncryptedSecrets, err = channelKeyInUse(ctx, r)
	return state, err
}

// AppSettingsUpdate is already validated/encrypted by the application layer.
// Preference changes retain existing owners such as platform.* and timezone.
type AppSettingsUpdate struct {
	Values                   map[string]*string
	Preferences              map[string]*string
	Initialize, DeleteLegacy bool
}

// UpdateAppSettings serializes read/validate/write, so concurrent saves cannot
// overwrite one another's fields and import cannot leave a half-migrated state.
func (s *Store) UpdateAppSettings(ctx context.Context, change func(AppSettingsSnapshot) (AppSettingsUpdate, error)) error {
	return s.Write(ctx, func(tx *Tx) error {
		state, err := readAppSettings(ctx, tx.tx)
		if err != nil {
			return err
		}
		if !state.Present {
			return errors.New("application settings require the database migration")
		}
		update, err := change(state)
		if err != nil {
			return err
		}
		for key, value := range update.Values {
			if key == AppSettingsMarker || key == "" {
				return errors.New("invalid application setting key")
			}
			if value == nil {
				_, err = tx.tx.ExecContext(ctx, `DELETE FROM app_settings WHERE key=?`, key)
			} else {
				_, err = tx.tx.ExecContext(ctx, `INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, key, *value, tx.now)
			}
			if err != nil {
				return fmt.Errorf("save application setting: %w", err)
			}
		}
		for key, value := range update.Preferences {
			if value == nil {
				err = tx.DeleteSetting(ctx, key)
			} else {
				err = tx.PutSetting(ctx, key, *value)
			}
			if err != nil {
				return err
			}
		}
		if update.DeleteLegacy {
			if _, err = tx.tx.ExecContext(ctx, `DELETE FROM settings WHERE key GLOB 'env.*'`); err != nil {
				return err
			}
		}
		if update.Initialize || len(update.Values) > 0 || len(update.Preferences) > 0 {
			_, err = tx.tx.ExecContext(ctx, `INSERT INTO app_settings(key,value,updated_at) VALUES(?,'1',?) ON CONFLICT(key) DO UPDATE SET updated_at=excluded.updated_at`, AppSettingsMarker, tx.now)
		}
		return err
	})
}

// CheckPublicAppSettings permits only local access/display metadata on a
// signed-out copy. The ordinary private-program checks remain in CheckSignedOut.
func (s *Store) CheckPublicAppSettings(ctx context.Context) error {
	state, err := s.AppSettings(ctx)
	if err != nil {
		return err
	}
	for name := range state.Values {
		if !config.ReadOnlySetting(name) {
			return fmt.Errorf("%w: it holds private application configuration", ErrNotSignedOut)
		}
	}
	return nil
}
