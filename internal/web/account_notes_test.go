package web

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

func newAccountNotesTestServer(t *testing.T, readOnly bool) (*server, *testEnv) {
	t.Helper()
	e, saved, _ := newConfigurationEnv(t, config.Source{})
	var dbPath string
	if err := e.db.R.QueryRowContext(context.Background(), `SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dbPath); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Dir(dbPath)
	s := &server{
		Deps: Deps{
			Log:      slog.New(slog.DiscardHandler),
			Store:    e.store,
			Accounts: saved,
			ReadOnly: readOnly,
		},
	}
	if readOnly {
		s.Accounts = nil
	}
	return s, e
}

func TestAccountNotesHandlers(t *testing.T) {
	s, e := newAccountNotesTestServer(t, false)
	ctx := context.Background()

	// Initially empty.
	req := httptest.NewRequest(http.MethodGet, "/settings/account-notes?platform=hackerone", nil)
	rec := httptest.NewRecorder()
	s.accountNotesGet(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var getReply accountNotesGetReply
	if err := json.Unmarshal(rec.Body.Bytes(), &getReply); err != nil {
		t.Fatal(err)
	}
	if getReply.Platform != "hackerone" || getReply.Note != "" || getReply.HasNote {
		t.Fatalf("unexpected initial get reply: %+v", getReply)
	}

	// Save via JSON (no restart required).
	const recoveryNote = "recovery-1111\nrecovery-2222"
	saveBody := `{"platform":"hackerone","note":"recovery-1111\nrecovery-2222"}`
	req = httptest.NewRequest(http.MethodPost, "/settings/account-notes", strings.NewReader(saveBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.accountNotesSave(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST JSON status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var saveReply accountNotesSaveReply
	if err := json.Unmarshal(rec.Body.Bytes(), &saveReply); err != nil {
		t.Fatal(err)
	}
	if saveReply.Platform != "hackerone" || !saveReply.HasNote || saveReply.UpdatedAt == "" {
		t.Fatalf("unexpected save reply: %+v", saveReply)
	}

	// Verify DB holds ciphertext, never plaintext.
	ct, _, err := e.store.AccountNoteCiphertext(ctx, "hackerone")
	if err != nil || ct == "" || strings.Contains(ct, "recovery-1111") {
		t.Fatalf("ciphertext in DB invalid: %q, err=%v", ct, err)
	}

	// GET returns decrypted note.
	req = httptest.NewRequest(http.MethodGet, "/settings/account-notes?platform=hackerone", nil)
	rec = httptest.NewRecorder()
	s.accountNotesGet(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET after save status = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &getReply); err != nil {
		t.Fatal(err)
	}
	if getReply.Note != recoveryNote || !getReply.HasNote || getReply.UpdatedAt == "" {
		t.Fatalf("unexpected get reply after save: %+v", getReply)
	}

	// Clear via form POST.
	form := url.Values{"platform": {"hackerone"}, "note": {"   "}}
	req = httptest.NewRequest(http.MethodPost, "/settings/account-notes", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	s.accountNotesSave(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST form clear status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saveReply); err != nil {
		t.Fatal(err)
	}
	if saveReply.HasNote || saveReply.UpdatedAt != "" {
		t.Fatalf("unexpected clear reply: %+v", saveReply)
	}

	// Unknown platform rejected.
	req = httptest.NewRequest(http.MethodGet, "/settings/account-notes?platform=notaplatform", nil)
	rec = httptest.NewRecorder()
	s.accountNotesGet(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown platform GET status = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/settings/account-notes", strings.NewReader(`{"platform":"network","note":"abc"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	s.accountNotesSave(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-platform group POST status = %d, want 400", rec.Code)
	}

	// Read-only or nil Accounts returns 404.
	ro, _ := newAccountNotesTestServer(t, true)
	req = httptest.NewRequest(http.MethodGet, "/settings/account-notes?platform=hackerone", nil)
	rec = httptest.NewRecorder()
	ro.accountNotesGet(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("read-only GET status = %d, want 404", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/settings/account-notes", strings.NewReader(`{"platform":"hackerone","note":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	ro.accountNotesSave(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("read-only POST status = %d, want 404", rec.Code)
	}
	// Ensure overrides import is used cleanly.
	_ = overrides.FromSaved
}
