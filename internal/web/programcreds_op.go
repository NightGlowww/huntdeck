package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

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

	if vaultID == "" {
		vaults, err := client.ListVaults(ctx)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
			return
		}
		vaultID = resolveDefaultVaultID(vaults, cfg.OnePassword.Vault)
		if vaultID == "" {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "No accessible 1Password vaults were found."))
			return
		}
	}

	var urls []string
	if u := deriveScopeURL(cred.Scope); u != "" {
		urls = append(urls, u)
	}
	if pu, err := url.Parse(strings.TrimSpace(p.URL)); err == nil && (pu.Scheme == "http" || pu.Scheme == "https") && pu.Host != "" {
		if !slices.Contains(urls, p.URL) {
			urls = append(urls, p.URL)
		}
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
	var fields []onepassword.ItemWriteField
	var secrets []string
	if primaryUser != "" {
		fields = append(fields, onepassword.ItemWriteField{Purpose: "USERNAME", Title: "username", Type: "text", Value: primaryUser})
	}
	if primaryPass != "" {
		fields = append(fields, onepassword.ItemWriteField{Purpose: "PASSWORD", Title: "password", Type: "concealed", Value: primaryPass})
		secrets = append(secrets, primaryPass)
	}
	keys := make([]string, 0, len(cred.Values))
	for k := range cred.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := cred.Values[k]
		if v == "" {
			continue
		}
		ft := "text"
		if credPassKey.MatchString(k) {
			ft = "concealed"
			secrets = append(secrets, v)
		}
		fields = append(fields, onepassword.ItemWriteField{
			SectionTitle: "Test Credentials",
			Title:        k,
			Type:         ft,
			Value:        v,
		})
	}
	var noteParts []string
	if d := strings.TrimSpace(cred.Details); d != "" {
		noteParts = append(noteParts, d)
	}
	if ins := strings.TrimSpace(cred.Instructions); ins != "" {
		noteParts = append(noteParts, ins)
	}
	if cred.ClaimedAt != nil {
		noteParts = append(noteParts, "Claimed: "+cred.ClaimedAt.UTC().Format(time.DateOnly))
	}
	if cred.ChangedAt != nil {
		noteParts = append(noteParts, "Rotated: "+cred.ChangedAt.UTC().Format(time.DateOnly))
	}

	syncTag := onepassword.SyncTag("cred", p.Platform+"|"+p.Handle+"|"+cred.ScopeID)
	item, created, err := onepassword.UpsertItem(ctx, client, onepassword.ItemWriteParams{
		VaultID:  vaultID,
		Title:    fmt.Sprintf("[HuntDeck] %s — %s", p.Name, cred.Scope),
		Category: "LOGIN",
		Notes:    strings.Join(noteParts, "\n\n"),
		URLs:     urls,
		Tags:     []string{"huntdeck", "huntdeck-test-cred", "platform:" + p.Platform, "program:" + p.Handle, syncTag},
		Fields:   fields,
	}, syncTag)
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

func deriveScopeURL(scope string) string {
	s := strings.TrimSpace(scope)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return s
		}
		return ""
	}
	s = strings.TrimPrefix(s, "*.")
	if strings.ContainsAny(s, " \t\n*") || !strings.Contains(s, ".") {
		return ""
	}
	return "https://" + s
}
