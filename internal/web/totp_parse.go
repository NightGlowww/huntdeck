package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/totp"
)

const (
	maxTOTPParseImageBytes = 8 << 20
	maxTOTPParseJSONBytes  = 64 << 10
)

type totpParseRequest struct {
	Text string `json:"text"`
}

type totpParseReply struct {
	Secret    string `json:"secret"`
	Issuer    string `json:"issuer"`
	Account   string `json:"account"`
	Code      string `json:"code"`
	Formatted string `json:"formatted"`
	Remaining int    `json:"remaining"`
	Period    int    `json:"period"`
}

func (s *server) translateOrRaw(r *http.Request, msg string) string {
	if s.messages != nil {
		return s.T(r, msg)
	}
	return msg
}

func (s *server) totpParse(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		writeJSONError(w, http.StatusNotFound, "not available in this read-only copy")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	var (
		parsed totp.Parsed
		err    error
	)

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, maxTOTPParseImageBytes)
		if err = r.ParseMultipartForm(4 << 20); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not find a valid 2FA QR code or secret."))
			return
		}
		if r.MultipartForm != nil {
			defer func() { _ = r.MultipartForm.RemoveAll() }()
		}
		file, _, fileErr := r.FormFile("image")
		switch {
		case fileErr == nil:
			defer func() { _ = file.Close() }()
			parsed, err = totp.ParseQRImage(file)
		case errors.Is(fileErr, http.ErrMissingFile):
			parsed, err = totp.ParseInput(r.FormValue("text"))
		default:
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not find a valid 2FA QR code or secret."))
			return
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, maxTOTPParseJSONBytes)
		var req totpParseRequest
		if err = json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not find a valid 2FA QR code or secret."))
			return
		}
		parsed, err = totp.ParseInput(req.Text)
	}

	if err != nil {
		if errors.Is(err, totp.ErrHOTPUnsupported) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "HOTP secrets are not supported; use a time-based (TOTP) authenticator secret."))
			return
		}
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not find a valid 2FA QR code or secret."))
		return
	}

	now := time.Now()
	code, err := totp.Code(parsed.Secret, now)
	if err != nil || len(code) != 6 {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not find a valid 2FA QR code or secret."))
		return
	}
	period := int(totp.Period / time.Second)
	remaining := period - int(now.Unix()%int64(period))

	writeJSON(w, http.StatusOK, totpParseReply{
		Secret:    parsed.Secret,
		Issuer:    parsed.Issuer,
		Account:   parsed.Account,
		Code:      code,
		Formatted: code[:3] + " " + code[3:],
		Remaining: remaining,
		Period:    period,
	})
}
