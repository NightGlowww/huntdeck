package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// AccountNoteCiphertext returns the encrypted note ciphertext and its update
// timestamp for platform, or ("", "", nil) if no note is stored.
func (s *Store) AccountNoteCiphertext(ctx context.Context, platform string) (ciphertext, updatedAt string, err error) {
	if platform == "" {
		return "", "", nil
	}
	err = s.db.R.QueryRowContext(ctx,
		`SELECT ciphertext, updated_at FROM account_notes WHERE platform = ?`, platform,
	).Scan(&ciphertext, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read account note: %w", err)
	}
	return ciphertext, updatedAt, nil
}

// AccountNoteFlags reports which platforms currently have a non-empty encrypted
// note saved. It never returns ciphertext.
func (s *Store) AccountNoteFlags(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := s.db.R.QueryContext(ctx, `SELECT platform FROM account_notes WHERE ciphertext <> ''`)
	if err != nil {
		return nil, fmt.Errorf("list account note flags: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var platform string
		if err := rows.Scan(&platform); err != nil {
			return nil, fmt.Errorf("scan account note flag: %w", err)
		}
		out[platform] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate account note flags: %w", err)
	}
	return out, nil
}

// HasAccountNoteCiphertext reports whether any encrypted account note row exists.
func (s *Store) HasAccountNoteCiphertext(ctx context.Context) (bool, error) {
	var exists bool
	err := s.db.R.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM account_notes WHERE ciphertext <> '')`).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("check account note ciphertext: %w", err)
	}
	return exists, nil
}

// SetAccountNoteCiphertext stores sealed ciphertext for platform.
func (s *Store) SetAccountNoteCiphertext(ctx context.Context, platform, ciphertext string, now time.Time) error {
	if platform == "" {
		return errors.New("account note platform is required")
	}
	if ciphertext == "" {
		return errors.New("account note ciphertext is required")
	}
	return s.Write(ctx, func(tx *Tx) error {
		updated := tx.now
		if !now.IsZero() {
			updated = ts(now)
		}
		_, err := tx.tx.ExecContext(ctx,
			`INSERT INTO account_notes(platform, ciphertext, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(platform) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
			platform, ciphertext, updated)
		if err != nil {
			return fmt.Errorf("save account note: %w", err)
		}
		return nil
	})
}

// DeleteAccountNote removes any stored account note for platform.
func (s *Store) DeleteAccountNote(ctx context.Context, platform string) error {
	if platform == "" {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		if _, err := tx.tx.ExecContext(ctx, `DELETE FROM account_notes WHERE platform = ?`, platform); err != nil {
			return fmt.Errorf("delete account note: %w", err)
		}
		return nil
	})
}
