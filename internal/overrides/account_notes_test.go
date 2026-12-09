package overrides

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/secretbox"
)

func TestAccountNotesEncryptionLifecycle(t *testing.T) {
	ctx := context.Background()
	s, st, dir := newSaved(t, nil)

	// Empty initially.
	note, updatedAt, err := s.AccountNote(ctx, "hackerone")
	if err != nil || note != "" || updatedAt != "" {
		t.Fatalf("initial AccountNote = (%q, %q, %v), want empty", note, updatedAt, err)
	}

	const secretBackup = "backup-code-1111\nbackup-code-2222\n"
	if err := s.SetAccountNote(ctx, "hackerone", secretBackup); err != nil {
		t.Fatal(err)
	}

	// Stored ciphertext is not plaintext and opens cleanly through AccountNote.
	ct, _, err := st.AccountNoteCiphertext(ctx, "hackerone")
	if err != nil || ct == "" || strings.Contains(ct, "backup-code-1111") {
		t.Fatalf("stored ciphertext invalid or plaintext: %q, err=%v", ct, err)
	}
	got, updatedAt, err := s.AccountNote(ctx, "hackerone")
	if err != nil || got != secretBackup || updatedAt == "" {
		t.Fatalf("AccountNote = (%q, %q, %v), want %q", got, updatedAt, err, secretBackup)
	}
	flags, err := s.AccountNoteFlags(ctx)
	if err != nil || !flags["hackerone"] {
		t.Fatalf("AccountNoteFlags = (%v, %v), want hackerone=true", flags, err)
	}

	// Cross-platform AAD binding: moving hackerone ciphertext to bugcrowd must fail decryption.
	if err := st.SetAccountNoteCiphertext(ctx, "bugcrowd", ct, st.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AccountNote(ctx, "bugcrowd"); err == nil {
		t.Fatal("AccountNote decrypted ciphertext sealed for a different platform")
	}
	if err := st.DeleteAccountNote(ctx, "bugcrowd"); err != nil {
		t.Fatal(err)
	}

	// Blank/whitespace note deletes the row.
	if err := s.SetAccountNote(ctx, "hackerone", "   \n\t  "); err != nil {
		t.Fatal(err)
	}
	got, updatedAt, err = s.AccountNote(ctx, "hackerone")
	if err != nil || got != "" || updatedAt != "" {
		t.Fatalf("after clear AccountNote = (%q, %q, %v), want empty", got, updatedAt, err)
	}
	flags, err = s.AccountNoteFlags(ctx)
	if err != nil || len(flags) != 0 {
		t.Fatalf("after clear AccountNoteFlags = (%v, %v), want empty", flags, err)
	}

	// Verify key file still exists.
	if _, err := os.Stat(filepath.Join(dir, secretbox.KeyFile)); err != nil {
		t.Fatal(err)
	}
}

func TestAccountNotesRefuseToReplaceMissingKeyWhenEncryptedDataExists(t *testing.T) {
	ctx := context.Background()
	s, _, dir := newSaved(t, nil)

	// Save a note, then remove secret.key to simulate a missing key backup.
	if err := s.SetAccountNote(ctx, "intigriti", "recovery-alpha-999"); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, secretbox.KeyFile)
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}

	// Reading must fail with ErrNoKey.
	if _, _, err := s.AccountNote(ctx, "intigriti"); !errors.Is(err, secretbox.ErrNoKey) {
		t.Fatalf("AccountNote without key err = %v, want ErrNoKey", err)
	}

	// Writing another platform's note must fail and MUST NOT create a replacement key!
	if err := s.SetAccountNote(ctx, "bugcrowd", "new-note"); !errors.Is(err, secretbox.ErrNoKey) {
		t.Fatalf("SetAccountNote without key err = %v, want ErrNoKey", err)
	}
	if _, statErr := os.Stat(keyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("SetAccountNote recreated secret.key while encrypted notes exist (stat err=%v)", statErr)
	}

	// Also test when app_settings has encrypted secrets and account_notes is empty.
	s2, _, dir2 := newSaved(t, map[string]string{"IT_TOKEN": "fixture-token"})
	keyPath2 := filepath.Join(dir2, secretbox.KeyFile)
	if err := os.Remove(keyPath2); err != nil {
		t.Fatal(err)
	}
	if err := s2.SetAccountNote(ctx, "hackerone", "note"); !errors.Is(err, secretbox.ErrNoKey) {
		t.Fatalf("SetAccountNote with encrypted app_settings and missing key err = %v, want ErrNoKey", err)
	}
	if _, statErr := os.Stat(keyPath2); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("SetAccountNote recreated secret.key while encrypted app_settings exist (stat err=%v)", statErr)
	}
}
