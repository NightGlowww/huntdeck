// Package overrides owns application configuration stored encrypted in SQLite.
// Legacy environment values are imported explicitly, once; subsequent reads,
// clears and resets never restore them. Secrets are write-only to the UI.
package overrides

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/secretbox"
	"github.com/mdpsec/huntdeck/internal/store"
)

// prefix identifies only the old encrypted overlay, consumed by Initialize.
const prefix = "env."

var ErrNotInitialized = errors.New("application settings have not been initialized; start HuntDeck to import existing configuration")

// UnreadableError never includes secret values. Runtime callers must reject it:
// treating an unreadable access password as empty would remove the access gate.
type UnreadableError struct {
	Fields         []string
	KeyUnavailable bool
	Err            error
}

func (e *UnreadableError) Error() string {
	if e.KeyUnavailable {
		return "application configuration key is unavailable; restore the original key from a backup"
	}
	return "application settings cannot be decrypted: " + strings.Join(e.Fields, ", ")
}
func (e *UnreadableError) Unwrap() error { return e.Err }

type Saved struct {
	store      *store.Store
	keyPath    string
	env        config.Source
	mu         sync.RWMutex
	opResolver func(context.Context, string) (string, error)
}

func New(st *store.Store, dataDir string, env config.Source) *Saved {
	return &Saved{store: st, keyPath: filepath.Join(dataDir, secretbox.KeyFile), env: env}
}

// SetOnePasswordResolver attaches the live op:// secret resolver used for
// features such as live 2FA codes backed by 1Password references.
func (s *Saved) SetOnePasswordResolver(fn func(context.Context, string) (string, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.opResolver = fn
	s.mu.Unlock()
}

func (s *Saved) resolveOP(ctx context.Context, ref string) (string, error) {
	if s == nil {
		return "", errors.New("onepassword resolver is not configured")
	}
	s.mu.RLock()
	fn := s.opResolver
	s.mu.RUnlock()
	if fn == nil {
		return "", errors.New("onepassword resolver is not configured")
	}
	return fn(ctx, ref)
}

// Initialized is read-only, including on databases from before this feature.
func (s *Saved) Initialized(ctx context.Context) (bool, error) {
	state, err := s.store.AppSettings(ctx)
	return state.Initialized, err
}
func (s *Saved) UpdatedAt(ctx context.Context) (time.Time, error) {
	state, err := s.store.AppSettings(ctx)
	return state.UpdatedAt, err
}

func (s *Saved) decode(rows map[string]string) (map[string]string, []string, error) {
	vals := map[string]string{}
	if len(rows) == 0 {
		return vals, nil, nil
	}
	box, err := secretbox.Load(s.keyPath)
	if err != nil {
		names := make([]string, 0, len(rows))
		for name := range rows {
			names = append(names, name)
		}
		slices.Sort(names)
		if len(names) > 0 {
			return vals, names, &UnreadableError{Fields: names, KeyUnavailable: true, Err: err}
		}
		return vals, nil, fmt.Errorf("application settings key is unavailable: %w", err)
	}
	var unreadable []string
	for name, sealed := range rows {
		value, openErr := box.Open(name, sealed)
		if openErr != nil {
			unreadable = append(unreadable, name)
		} else {
			vals[name] = value
		}
	}
	slices.Sort(unreadable)
	if len(unreadable) > 0 {
		return vals, unreadable, &UnreadableError{Fields: unreadable}
	}
	return vals, nil, nil
}

func (s *Saved) source(state store.AppSettingsSnapshot, vals map[string]string) config.Source {
	// The time zone keeps its original preference owner, including the browser's
	// inherited default and notification times. Poll schedules are read by Schedule.
	if timezone, ok := state.Preferences[store.TimezoneSetting]; ok {
		vals["HUNTDECK_TIMEZONE"] = timezone
	}
	return config.BootstrapSource(s.env).Overlay(config.ManagedValues(vals))
}

// Source never imports or writes. Before initialization it refuses rather than
// silently operating with an empty gate or an unrelated environment credential.
func (s *Saved) Source(ctx context.Context) (config.Source, []string, error) {
	state, err := s.store.AppSettings(ctx)
	if err != nil {
		return config.Source{}, nil, err
	}
	if !state.Initialized {
		return config.Source{}, nil, ErrNotInitialized
	}
	vals, unreadable, err := s.decode(state.Values)
	if err != nil {
		return config.Source{}, unreadable, err
	}
	bootstrap, err := config.Load(config.BootstrapSource(s.env))
	if err != nil {
		return config.Source{}, nil, err
	}
	if bootstrap.ReadOnly {
		for name := range state.Values {
			if !config.ReadOnlySetting(name) {
				return config.Source{}, nil, fmt.Errorf("read-only install holds private application configuration: %s", name)
			}
		}
	}
	return s.source(state, vals), nil, nil
}
func (s *Saved) Config(ctx context.Context) (config.Config, error) {
	src, _, err := s.Source(ctx)
	if err != nil {
		return config.Config{}, err
	}
	cfg, err := config.Load(src)
	if err != nil {
		return config.Config{}, err
	}
	if err = config.Check(cfg); err != nil {
		return config.Config{}, err
	}
	return cfg, nil
}

const (
	FromSaved = "saved"
	FromEnv   = "env" // legacy compatibility constant; initialized Fields never use it
	FromNone  = ""
)

type FieldState struct {
	config.Field
	Value           string
	Set             bool
	From            string
	FromOnePassword bool
	EnvSet          bool // retained for callers; always false after initialization
	Unreadable      bool
	KeyUnavailable  bool
	UpdatedAt       time.Time
}

func (s *Saved) Fields(ctx context.Context) ([]FieldState, error) {
	state, err := s.store.AppSettings(ctx)
	if err != nil {
		return nil, err
	}
	if !state.Initialized {
		return nil, ErrNotInitialized
	}
	vals, unreadable, err := s.decode(state.Values)
	var bad *UnreadableError
	if err != nil && !errors.As(err, &bad) {
		return nil, err
	}
	keyUnavailable := bad != nil && bad.KeyUnavailable
	if !keyUnavailable && state.EncryptedSecrets {
		_, keyErr := secretbox.Load(s.keyPath)
		keyUnavailable = keyErr != nil
	}
	out := make([]FieldState, 0, len(config.Editable))
	for _, f := range config.Editable {
		st := FieldState{Field: f, Unreadable: slices.Contains(unreadable, f.Name), KeyUnavailable: keyUnavailable, UpdatedAt: state.Updated[f.Name]}
		value, present := vals[f.Name]
		if _, sealed := state.Values[f.Name]; sealed {
			st.From = FromSaved
		}
		st.Set = present && value != ""
		st.FromOnePassword = present && onepassword.IsReference(value)
		if !f.Secret() {
			st.Value = value
		}
		out = append(out, st)
	}
	return out, nil
}
func (f FieldState) On() bool {
	v := f.Value
	if v == "" {
		v = f.Default
	}
	on, _ := strconv.ParseBool(v)
	return on
}

type ValidationError struct{ Err error }

func (e ValidationError) Error() string { return e.Err.Error() }
func (e ValidationError) Unwrap() error { return e.Err }

// Save atomically changes initialized application settings. nil restores the
// product default, never an environment value. Blank secret inputs are handled
// by the form layer; an explicit empty string really clears the saved value.
func (s *Saved) Save(ctx context.Context, changes map[string]*string) error {
	if len(changes) == 0 {
		return nil
	}
	return s.store.UpdateAppSettings(ctx, func(state store.AppSettingsSnapshot) (store.AppSettingsUpdate, error) {
		if !state.Initialized {
			return store.AppSettingsUpdate{}, ErrNotInitialized
		}
		vals, unreadable, err := s.decode(state.Values)
		if err != nil {
			var bad *UnreadableError
			if !errors.As(err, &bad) {
				return store.AppSettingsUpdate{}, err
			}
			if _, keyErr := secretbox.Load(s.keyPath); keyErr != nil {
				return store.AppSettingsUpdate{}, err
			}
			for _, name := range unreadable {
				if _, replaced := changes[name]; !replaced {
					return store.AppSettingsUpdate{}, err
				}
			}
		}
		update := store.AppSettingsUpdate{Values: map[string]*string{}, Preferences: map[string]*string{}}
		for name, value := range changes {
			if _, ok := config.ManagedField(name); !ok {
				return update, fmt.Errorf("%s: %w", name, config.ErrUnmanagedField)
			}
			if value == nil {
				delete(vals, name)
			} else {
				vals[name] = *value
			}
		}
		if err = validateChanges(s.env, state, vals, changes, &update); err != nil {
			return update, ValidationError{Err: err}
		}
		box, err := secretbox.Load(s.keyPath)
		if errors.Is(err, secretbox.ErrNoKey) && !state.EncryptedSecrets {
			box, err = secretbox.LoadOrCreate(s.keyPath)
		}
		if err != nil {
			return update, fmt.Errorf("application settings key is unavailable: %w", err)
		}
		for name, value := range changes {
			if preferenceOwned(name) {
				continue
			}
			if value == nil {
				update.Values[name] = nil
				continue
			}
			sealed, sealErr := box.Seal(name, *value)
			if sealErr != nil {
				return update, sealErr
			}
			update.Values[name] = &sealed
		}
		return update, nil
	})
}

// pollPrefix marks only an explicit account save, never automatic migration.
const pollPrefix = "accounts.poll."

func (s *Saved) PollAfterRestart(ctx context.Context, platformName string) error {
	return s.store.Write(ctx, func(tx *store.Tx) error { return tx.PutSetting(ctx, pollPrefix+platformName, "1") })
}
func (s *Saved) TakePollAfterRestart(ctx context.Context) ([]string, error) {
	rows, err := s.store.Settings(ctx, pollPrefix)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	var names []string
	err = s.store.Write(ctx, func(tx *store.Tx) error {
		names = names[:0]
		for key := range rows {
			names = append(names, strings.TrimPrefix(key, pollPrefix))
			if err := tx.DeleteSetting(ctx, key); err != nil {
				return err
			}
		}
		return nil
	})
	slices.Sort(names)
	return names, err
}
