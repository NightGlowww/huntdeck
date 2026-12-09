package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/db"
)

func TestAccountNotesStoreLifecycleAndSeedExclusion(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t, nil)

	ct, updatedAt, err := s.AccountNoteCiphertext(ctx, "hackerone")
	if err != nil || ct != "" || updatedAt != "" {
		t.Fatalf("empty AccountNoteCiphertext = (%q, %q, %v), want empty", ct, updatedAt, err)
	}
	flags, err := s.AccountNoteFlags(ctx)
	if err != nil || len(flags) != 0 {
		t.Fatalf("empty AccountNoteFlags = (%v, %v), want empty", flags, err)
	}
	has, err := s.HasAccountNoteCiphertext(ctx)
	if err != nil || has {
		t.Fatalf("HasAccountNoteCiphertext = (%v, %v), want false", has, err)
	}

	at1 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	if err := s.SetAccountNoteCiphertext(ctx, "hackerone", "v1:sealed-h1-note", at1); err != nil {
		t.Fatal(err)
	}
	at2 := at1.Add(5 * time.Minute)
	if err := s.SetAccountNoteCiphertext(ctx, "bugcrowd", "v1:sealed-bc-note", at2); err != nil {
		t.Fatal(err)
	}

	ct, updatedAt, err = s.AccountNoteCiphertext(ctx, "hackerone")
	if err != nil || ct != "v1:sealed-h1-note" || updatedAt != ts(at1) {
		t.Fatalf("AccountNoteCiphertext = (%q, %q, %v), want (%q, %q, nil)", ct, updatedAt, err, "v1:sealed-h1-note", ts(at1))
	}
	flags, err = s.AccountNoteFlags(ctx)
	if err != nil || !flags["hackerone"] || !flags["bugcrowd"] || len(flags) != 2 {
		t.Fatalf("AccountNoteFlags = (%v, %v), want hackerone and bugcrowd", flags, err)
	}
	has, err = s.HasAccountNoteCiphertext(ctx)
	if err != nil || !has {
		t.Fatalf("HasAccountNoteCiphertext = (%v, %v), want true", has, err)
	}

	// Update existing row.
	at3 := at2.Add(time.Minute)
	if err := s.SetAccountNoteCiphertext(ctx, "hackerone", "v1:sealed-h1-updated", at3); err != nil {
		t.Fatal(err)
	}
	ct, updatedAt, err = s.AccountNoteCiphertext(ctx, "hackerone")
	if err != nil || ct != "v1:sealed-h1-updated" || updatedAt != ts(at3) {
		t.Fatalf("updated AccountNoteCiphertext = (%q, %q, %v)", ct, updatedAt, err)
	}

	// Ensure account_notes never leaks into exported seeds.
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	seed := filepath.Join(t.TempDir(), "seed.db")
	if _, err := s.ExportSeed(ctx, seed, migs, SeedOptions{}); err != nil {
		t.Fatal(err)
	}
	seedBytes, err := os.ReadFile(seed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(seedBytes, []byte("v1:sealed-h1-updated")) || bytes.Contains(seedBytes, []byte("v1:sealed-bc-note")) {
		t.Fatal("exported seed contains account note ciphertext")
	}

	// Delete one row and verify flags update.
	if err := s.DeleteAccountNote(ctx, "hackerone"); err != nil {
		t.Fatal(err)
	}
	ct, updatedAt, err = s.AccountNoteCiphertext(ctx, "hackerone")
	if err != nil || ct != "" || updatedAt != "" {
		t.Fatalf("deleted AccountNoteCiphertext = (%q, %q, %v), want empty", ct, updatedAt, err)
	}
	flags, err = s.AccountNoteFlags(ctx)
	if err != nil || flags["hackerone"] || !flags["bugcrowd"] || len(flags) != 1 {
		t.Fatalf("after delete AccountNoteFlags = (%v, %v), want only bugcrowd", flags, err)
	}
}
