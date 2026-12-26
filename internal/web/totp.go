package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

type totpItem struct {
	Platform  string `json:"platform"`
	Field     string `json:"field"`
	Code      string `json:"code"`
	Formatted string `json:"formatted"`
	Remaining int    `json:"remaining"`
	Period    int    `json:"period"`
}

type totpResponse struct {
	Items []totpItem `json:"items"`
}

// totpCodes returns live 6-digit TOTP codes for configured *_TOTP_SECRET
// fields without ever exposing the underlying base32 secrets.
func (s *server) totpCodes(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	field := strings.TrimSpace(r.URL.Query().Get("field"))
	var snaps []overrides.TOTPSnapshot
	var err error
	if field == "" && platform == "" {
		// A list request is never a reason to retrieve every vault code.
		snaps, err = s.Accounts.TOTPWidgets(r.Context(), time.Now())
	} else {
		// Select before resolving. A countdown for one account used to read
		// every other vault entry, even when both filters disagreed.
		for _, f := range config.Editable {
			if !strings.HasSuffix(f.Name, "_TOTP_SECRET") || (platform != "" && f.Group != platform) || (field != "" && f.Name != field) {
				continue
			}
			var snap overrides.TOTPSnapshot
			var ok bool
			snap, ok, err = s.Accounts.TOTPCode(r.Context(), f.Name, time.Time{})
			if ok {
				snaps = append(snaps, snap)
			}
			break
		}
	}
	if err != nil {
		s.Log.Error("settings totp: read codes", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "could not read TOTP codes")
		return
	}
	items := make([]totpItem, 0, len(snaps))
	for _, snap := range snaps {
		mf, ok := config.ManagedField(snap.Field)
		if !ok || snap.Code == "" {
			continue
		}
		items = append(items, totpItem{
			Platform:  mf.Group,
			Field:     snap.Field,
			Code:      snap.Code,
			Formatted: snap.Formatted,
			Remaining: snap.Remaining,
			Period:    snap.Period,
		})
	}
	writeJSON(w, http.StatusOK, totpResponse{Items: items})
}
