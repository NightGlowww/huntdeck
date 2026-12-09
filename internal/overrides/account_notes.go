package overrides

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/mdpsec/huntdeck/internal/secretbox"
)

const accountNoteAADPrefix = "account_note:"

// AccountNote decrypts and returns the saved note/backup codes for platform.
// If no note is stored, it returns ("", "", nil).
func (s *Saved) AccountNote(ctx context.Context, platform string) (note, updatedAt string, err error) {
	if platform == "" {
		return "", "", nil
	}
	ct, updatedAt, err := s.store.AccountNoteCiphertext(ctx, platform)
	if err != nil {
		return "", "", err
	}
	if ct == "" {
		return "", "", nil
	}
	box, err := secretbox.Load(s.keyPath)
	if err != nil {
		return "", "", &UnreadableError{
			Fields:         []string{accountNoteAADPrefix + platform},
			KeyUnavailable: errors.Is(err, secretbox.ErrNoKey),
			Err:            err,
		}
	}
	plain, err := box.Open(accountNoteAADPrefix+platform, ct)
	if err != nil {
		return "", "", &UnreadableError{
			Fields: []string{accountNoteAADPrefix + platform},
			Err:    err,
		}
	}
	return plain, updatedAt, nil
}

// SetAccountNote encrypts and stores note for platform, or deletes the row
// when note contains only whitespace. It never creates a replacement key when
// encrypted data already exists in app_settings, notify_channels, or account_notes.
func (s *Saved) SetAccountNote(ctx context.Context, platform, note string) error {
	if platform == "" {
		return errors.New("account note platform is required")
	}
	if strings.TrimSpace(note) == "" {
		return s.store.DeleteAccountNote(ctx, platform)
	}
	box, err := secretbox.Load(s.keyPath)
	if errors.Is(err, secretbox.ErrNoKey) {
		state, stateErr := s.store.AppSettings(ctx)
		if stateErr != nil {
			return stateErr
		}
		hasNotes, notesErr := s.store.HasAccountNoteCiphertext(ctx)
		if notesErr != nil {
			return notesErr
		}
		if state.EncryptedSecrets || len(state.Values) > 0 || len(state.Legacy) > 0 || hasNotes {
			return &UnreadableError{
				Fields:         []string{accountNoteAADPrefix + platform},
				KeyUnavailable: true,
				Err:            err,
			}
		}
		box, err = secretbox.LoadOrCreate(s.keyPath)
	}
	if err != nil {
		return fmt.Errorf("account notes key is unavailable: %w", err)
	}
	sealed, err := box.Seal(accountNoteAADPrefix+platform, note)
	if err != nil {
		return err
	}
	return s.store.SetAccountNoteCiphertext(ctx, platform, sealed, s.store.Now())
}

// AccountNoteFlags reports which platforms have a saved encrypted note.
func (s *Saved) AccountNoteFlags(ctx context.Context) (map[string]bool, error) {
	return s.store.AccountNoteFlags(ctx)
}
