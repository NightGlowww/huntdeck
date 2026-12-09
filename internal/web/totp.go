package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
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
	snaps, err := s.Accounts.TOTPCodes(r.Context(), time.Now())
	if err != nil {
		s.Log.Error("settings totp: read codes", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "could not read TOTP codes")
		return
	}
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	field := strings.TrimSpace(r.URL.Query().Get("field"))
	items := make([]totpItem, 0, len(snaps))
	for _, snap := range snaps {
		mf, ok := config.ManagedField(snap.Field)
		if !ok {
			continue
		}
		if platform != "" && mf.Group != platform {
			continue
		}
		if field != "" && snap.Field != field {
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
