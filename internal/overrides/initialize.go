package overrides

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Initialize imports exactly once. Existing saved values, including explicit
// clears, win over legacy variables/files/aliases. No network client, poll marker
// or session jar is touched. Validation and ciphertext migration commit together.
func (s *Saved) Initialize(ctx context.Context) error {
	return s.store.UpdateAppSettings(ctx, func(state store.AppSettingsSnapshot) (store.AppSettingsUpdate, error) {
		if state.Initialized {
			// Reading initialized values never creates or replaces a key.
			// Every write also checks the shared ciphertext ownership snapshot.
			_, _, err := s.decode(state.Values)
			return store.AppSettingsUpdate{}, err
		}
		vals := map[string]string{}
		var box *secretbox.Box
		if len(state.Legacy) > 0 {
			var err error
			vals, _, err = s.decode(state.Legacy)
			if err != nil {
				return store.AppSettingsUpdate{}, err
			}
		}
		// The UI display timezone and the original runtime timezone can differ.
		// Preserve the browser's old effective timezone before promoting the
		// display preference to the application's resolved runtime configuration.
		if _, saved := vals["HUNTDECK_CHROME_TIMEZONE"]; !saved {
			field, _ := config.ManagedField("HUNTDECK_CHROME_TIMEZONE")
			browserZone, set, err := config.LegacyValue(s.env, field)
			if err != nil {
				return store.AppSettingsUpdate{}, err
			}
			if !set {
				field, _ = config.ManagedField("HUNTDECK_TIMEZONE")
				browserZone, set, err = config.LegacyValue(s.env, field)
				if err != nil {
					return store.AppSettingsUpdate{}, err
				}
				if !set {
					browserZone = config.DefaultTimezone
				}
			}
			vals["HUNTDECK_CHROME_TIMEZONE"] = browserZone
		}
		for _, f := range config.Managed {
			// Preference-owned values have always taken precedence over config defaults.
			if value, ok, err := preferenceValue(state, f.Name); err != nil {
				return store.AppSettingsUpdate{}, err
			} else if ok {
				vals[f.Name] = value
				continue
			}
			if _, saved := vals[f.Name]; saved {
				continue
			}
			value, present, err := config.LegacyValue(s.env, f)
			if err != nil {
				return store.AppSettingsUpdate{}, err
			}
			if present {
				vals[f.Name] = value
			}
		}
		bootstrap, err := config.Load(config.BootstrapSource(s.env))
		if err != nil {
			return store.AppSettingsUpdate{}, ValidationError{Err: err}
		}
		if bootstrap.ReadOnly {
			for name, value := range vals {
				field, known := config.ManagedField(name)
				if !known {
					return store.AppSettingsUpdate{}, fmt.Errorf("%s is not recognized on a read-only install", name)
				}
				if value != "" && field.Secret() && !config.ReadOnlySetting(name) {
					return store.AppSettingsUpdate{}, fmt.Errorf("read-only install cannot import private credentials: %s", name)
				}
			}
		}
		cfg, err := config.Load(config.BootstrapSource(s.env).Overlay(config.ManagedValues(vals)))
		if err != nil {
			return store.AppSettingsUpdate{}, ValidationError{Err: err}
		}
		if err = config.Check(cfg); err != nil {
			return store.AppSettingsUpdate{}, ValidationError{Err: err}
		}
		if _, set := vals["HUNTDECK_SCAN_READ_BATCH"]; set {
			vals["HUNTDECK_SCAN_READ_BATCH"] = strconv.Itoa(cfg.ScanReadBatch)
		}
		update := store.AppSettingsUpdate{Values: map[string]*string{}, Preferences: map[string]*string{}, Initialize: true, DeleteLegacy: true}
		if err = importPreferences(state, vals, cfg, &update); err != nil {
			return update, ValidationError{Err: err}
		}
		// Public read-only installs may retain their own access/display configuration,
		// but not dormant account/integration fields. Active private features were
		// rejected above, before anything is discarded or marked imported.
		if cfg.ReadOnly {
			for name := range vals {
				if !config.ReadOnlySetting(name) {
					if _, known := config.ManagedField(name); !known {
						return update, fmt.Errorf("%s is not recognized on a read-only install", name)
					}
					delete(vals, name)
				}
			}
		}
		box, err = secretbox.Load(s.keyPath)
		if errors.Is(err, secretbox.ErrNoKey) && !state.EncryptedSecrets {
			box, err = secretbox.LoadOrCreate(s.keyPath)
		}
		if err != nil {
			return update, fmt.Errorf("application settings key is unavailable: %w", err)
		}
		for name, value := range vals {
			if preferenceOwned(name) {
				continue
			}
			sealed, err := box.Seal(name, value)
			if err != nil {
				return update, err
			}
			update.Values[name] = &sealed
		}
		return update, nil
	})
}
