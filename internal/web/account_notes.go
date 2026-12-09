package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/overrides"
	"github.com/mdpsec/huntdeck/internal/secretbox"
)

const maxAccountNotesBodyBytes = 64 << 10

type accountNotesGetReply struct {
	Platform  string `json:"platform"`
	Note      string `json:"note"`
	UpdatedAt string `json:"updated_at"`
	HasNote   bool   `json:"has_note"`
}

type accountNotesSaveRequest struct {
	Platform string `json:"platform"`
	Note     string `json:"note"`
}

type accountNotesSaveReply struct {
	Platform  string `json:"platform"`
	HasNote   bool   `json:"has_note"`
	UpdatedAt string `json:"updated_at"`
}

func (s *server) accountNotesGet(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if !isAccountPlatform(platform) {
		writeJSONError(w, http.StatusBadRequest, "unknown platform")
		return
	}

	note, updatedAt, err := s.Accounts.AccountNote(r.Context(), platform)
	if err != nil {
		var bad *overrides.UnreadableError
		if errors.Is(err, secretbox.ErrNoKey) || errors.As(err, &bad) {
			writeJSONError(w, http.StatusServiceUnavailable, s.translateOrRaw(r, "Saved configuration storage is unavailable. Restore the data backup before changing these settings."))
			return
		}
		s.apiServerError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, accountNotesGetReply{
		Platform:  platform,
		Note:      note,
		UpdatedAt: updatedAt,
		HasNote:   note != "",
	})
}

func (s *server) accountNotesSave(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxAccountNotesBodyBytes)

	var platform, note string
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/json") {
		var req accountNotesSaveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not update notes."))
			return
		}
		platform = req.Platform
		note = req.Note
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not update notes."))
			return
		}
		platform = r.PostFormValue("platform")
		note = r.PostFormValue("note")
	}

	platform = strings.TrimSpace(platform)
	if !isAccountPlatform(platform) {
		writeJSONError(w, http.StatusBadRequest, "unknown platform")
		return
	}

	if err := s.Accounts.SetAccountNote(r.Context(), platform, note); err != nil {
		var bad *overrides.UnreadableError
		if errors.Is(err, secretbox.ErrNoKey) || errors.As(err, &bad) {
			writeJSONError(w, http.StatusServiceUnavailable, s.translateOrRaw(r, "Saved configuration storage is unavailable. Restore the data backup before changing these settings."))
			return
		}
		s.apiServerError(w, r, err)
		return
	}

	hasNote := strings.TrimSpace(note) != ""
	var updatedAt string
	if hasNote {
		_, updatedAt, _ = s.Accounts.AccountNote(r.Context(), platform)
	}

	writeJSON(w, http.StatusOK, accountNotesSaveReply{
		Platform:  platform,
		HasNote:   hasNote,
		UpdatedAt: updatedAt,
	})
}
