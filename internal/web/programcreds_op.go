package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/onepassword"
)

type saveCredOnePasswordRequest struct {
	ScopeID string `json:"scope_id"`
	VaultID string `json:"vault_id"`
}

// saveCredToOnePassword idempotently upserts a held program test credential set
// into a 1Password vault without ever echoing secret values in the response.
func (s *server) saveCredToOnePassword(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.TestCredentials == nil || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	p, ok := s.labelTarget(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOnePasswordBodyBytes)
	var scopeID, vaultID string
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/json") {
		var req saveCredOnePasswordRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not save test credentials to 1Password."))
			return
		}
		scopeID, vaultID = strings.TrimSpace(req.ScopeID), strings.TrimSpace(req.VaultID)
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not save test credentials to 1Password."))
			return
		}
		scopeID, vaultID = strings.TrimSpace(r.PostFormValue("scope_id")), strings.TrimSpace(r.PostFormValue("vault_id"))
	}

	view, err := s.TestCredentials.Stored(r.Context(), p.Platform, p.Handle)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not read stored test credentials."))
		return
	}
	matchedIdx := -1
	for i, c := range view.Credentials {
		if c.ScopeID == scopeID || (scopeID == "" && c.Held && len(c.Values) > 0) {
			if c.Held && len(c.Values) > 0 {
				matchedIdx = i
				break
			}
		}
	}
	if matchedIdx < 0 {
		writeJSONError(w, http.StatusNotFound, s.translateOrRaw(r, "No held test credentials were found for this scope."))
		return
	}
	cred := view.Credentials[matchedIdx]

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordWriteTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	defer closeFn()

	vaultID, err = resolveTargetVaultID(ctx, client, vaultID, cfg.OnePassword.CredsVault, cfg.OnePassword.Vault)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	if vaultID == "" {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "No accessible 1Password vaults were found."))
		return
	}

	primaryUser, primaryPass := cred.Username, cred.Password
	if len(cred.Accounts) > 0 {
		if primaryUser == "" {
			primaryUser = cred.Accounts[0].Username
		}
		if primaryPass == "" {
			primaryPass = cred.Accounts[0].Password
		}
	}
	params, syncTag, secrets := onepassword.BuildTestCredentialItem(vaultID, onepassword.TestCredentialItemInput{
		Platform:     p.Platform,
		Handle:       p.Handle,
		ProgramName:  p.Name,
		ProgramURL:   p.URL,
		ScopeID:      cred.ScopeID,
		Scope:        cred.Scope,
		Username:     primaryUser,
		Password:     primaryPass,
		Details:      cred.Details,
		Instructions: cred.Instructions,
		Values:       cred.Values,
		ClaimedAt:    cred.ClaimedAt,
		ChangedAt:    cred.ChangedAt,
	})
	item, created, err := onepassword.UpsertItem(ctx, client, params, syncTag)
	if err != nil {
		if onepassword.IsWriteDenied(err) {
			writeJSONError(w, http.StatusForbidden, s.translateOrRaw(r, "This 1Password token does not have write permission for the selected vault. Grant write access on a dedicated vault and try again."))
			return
		}
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, append(secrets, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal())...))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"created":  created,
		"title":    item.Title,
		"vault_id": item.VaultID,
	})
}
