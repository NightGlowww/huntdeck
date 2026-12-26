package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
)

const (
	onePasswordVerifyTimeout   = 20 * time.Second
	onePasswordDiscoverTimeout = 20 * time.Second
	onePasswordWriteTimeout    = 20 * time.Second
)

var allOnePasswordGroups = []string{
	config.GroupHackerOne, config.GroupBugcrowd, config.GroupIntigriti, config.GroupYesWeHack,
	config.GroupVulBox, config.GroupIssueHunt, config.GroupGObugfree, config.GroupInspectiv, config.GroupCyberBay,
	config.GroupHuntMail, config.GroupNetwork, config.GroupAI, config.GroupPojia, config.GroupScan, config.GroupJev,
}

func isOnePasswordBindableGroup(group string) bool {
	return slices.Contains(allOnePasswordGroups, group)
}

func isAllowedBulkBindField(name string) bool {
	for _, g := range allOnePasswordGroups {
		if slices.Contains(onepassword.GroupBindableFields(g), name) {
			return true
		}
	}
	return false
}

func onePasswordDisplayGroupLabel(group string) string {
	if isAccountPlatform(group) {
		return platformLabel(group)
	}
	switch group {
	case config.GroupHuntMail:
		return "HuntMail"
	case config.GroupNetwork:
		return "Network and login browser"
	case config.GroupAI:
		return "AI policy extraction"
	case config.GroupPojia:
		return "POJIA reports"
	case config.GroupScan:
		return "Scan handoff"
	case config.GroupJev:
		return "Decision model"
	default:
		return group
	}
}

type onePasswordVerifyResult struct {
	Scope string `json:"scope"`
	Group string `json:"group"`
	Field string `json:"field"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type onePasswordVerifyResponse struct {
	OK      bool                      `json:"ok"`
	Total   int                       `json:"total"`
	Passed  int                       `json:"passed"`
	Failed  int                       `json:"failed"`
	Results []onePasswordVerifyResult `json:"results"`
}

// onePasswordVerify resolves every op:// reference currently stored in
// app_settings and notify_channels and reports per-reference health without
// ever returning secret values.
func (s *server) onePasswordVerify(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	type target struct {
		scope, group, field, ref string
	}
	var targets []target
	src, _, err := s.Accounts.Source(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not load 1Password settings."))
		return
	}
	for _, g := range allOnePasswordGroups {
		for _, fieldName := range onepassword.GroupBindableFields(g) {
			mf, exists := config.ManagedField(fieldName)
			if !exists {
				continue
			}
			val, found := src.Lookup(mf)
			if found && onepassword.IsReference(val) {
				targets = append(targets, target{scope: "settings", group: g, field: fieldName, ref: strings.TrimSpace(val)})
			}
		}
	}
	if s.Store != nil {
		if chans, err := s.Store.NotifyChannels(r.Context()); err == nil {
			for _, ch := range chans {
				if ch.ConfigUnreadable {
					continue
				}
				for _, nr := range notify.ParseConfig(ch.Config).OnePasswordRefs(ch.Kind) {
					targets = append(targets, target{scope: "notify", group: ch.Name, field: nr.Field, ref: nr.Ref})
				}
			}
		}
	}

	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, onePasswordVerifyResponse{OK: true, Results: []onePasswordVerifyResult{}})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordVerifyTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	defer closeFn()

	refs := make([]string, len(targets))
	for i, t := range targets {
		refs[i] = t.ref
	}
	vals, errs := onepassword.ResolveAll(ctx, client, refs)
	results := make([]onePasswordVerifyResult, 0, len(targets))
	passed, failed := 0, 0
	for _, t := range targets {
		if rerr, isErr := errs[t.ref]; isErr {
			failed++
			results = append(results, onePasswordVerifyResult{
				Scope: t.scope,
				Group: t.group,
				Field: t.field,
				OK:    false,
				Error: s.onePasswordErrorText(r, rerr, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal(), t.ref),
			})
			continue
		}
		if _, hasVal := vals[t.ref]; !hasVal {
			failed++
			results = append(results, onePasswordVerifyResult{
				Scope: t.scope,
				Group: t.group,
				Field: t.field,
				OK:    false,
				Error: s.translateOrRaw(r, "1Password returned an empty value for this reference."),
			})
			continue
		}
		passed++
		results = append(results, onePasswordVerifyResult{
			Scope: t.scope,
			Group: t.group,
			Field: t.field,
			OK:    true,
		})
	}
	writeJSON(w, http.StatusOK, onePasswordVerifyResponse{
		OK:      failed == 0,
		Total:   len(targets),
		Passed:  passed,
		Failed:  failed,
		Results: results,
	})
}

type onePasswordDiscoverSuggestion struct {
	Field       string `json:"field"`
	OpRef       string `json:"op_ref"`
	SourceLabel string `json:"source_label"`
	AlreadyOP   bool   `json:"already_op"`
}

type onePasswordDiscoverMatch struct {
	Problem     string                          `json:"problem,omitempty"`
	Group       string                          `json:"group"`
	Label       string                          `json:"label"`
	ItemID      string                          `json:"item_id"`
	ItemTitle   string                          `json:"item_title"`
	Suggestions []onePasswordDiscoverSuggestion `json:"suggestions"`
}

type onePasswordDiscoverResponse struct {
	VaultID string                     `json:"vault_id"`
	Matches []onePasswordDiscoverMatch `json:"matches"`
}

// onePasswordDiscover scans a vault for items matching HuntDeck platforms and
// integration groups, returning proposed immutable op:// bindings with zero secrets.
func (s *server) onePasswordDiscover(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	vaultID := strings.TrimSpace(r.URL.Query().Get("vault"))

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordDiscoverTimeout)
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

	items, err := client.ListItems(ctx, vaultID)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	fieldsState, err := s.Accounts.Fields(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not load 1Password settings."))
		return
	}
	alreadyOP := make(map[string]bool, len(fieldsState))
	for _, f := range fieldsState {
		if f.FromOnePassword {
			alreadyOP[f.Name] = true
		}
	}

	if r.URL.Query().Get("scope") == "logins" {
		matches, err := s.platformLoginMatches(ctx, r, client, vaultID, items)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, s.translateOrRaw(r, "Could not scan 1Password vault."))
			return
		}
		writeJSON(w, http.StatusOK, onePasswordDiscoverResponse{VaultID: vaultID, Matches: matches})
		return
	}

	itemCache := map[string]onepassword.Item{}
	matches := make([]onePasswordDiscoverMatch, 0)
	for _, g := range allOnePasswordGroups {
		keywords := onepassword.GroupKeywords(g)
		var best *onepassword.ItemSummary
		for i := range items {
			if itemMatchesKeywords(items[i], keywords) {
				best = &items[i]
				break
			}
		}
		if best == nil {
			continue
		}
		full, cached := itemCache[best.ID]
		if !cached {
			full, err = client.GetItem(ctx, vaultID, best.ID)
			if err != nil {
				continue
			}
			itemCache[best.ID] = full
		}
		sugs := onepassword.SuggestGroupBindings(vaultID, full, g)
		if len(sugs) == 0 {
			continue
		}
		mapped := make([]onePasswordDiscoverSuggestion, 0, len(sugs))
		for _, sg := range sugs {
			mapped = append(mapped, onePasswordDiscoverSuggestion{
				Field:       sg.FieldName,
				OpRef:       sg.OpRef,
				SourceLabel: sg.SourceLabel,
				AlreadyOP:   alreadyOP[sg.FieldName],
			})
		}
		matches = append(matches, onePasswordDiscoverMatch{
			Group:       g,
			Label:       s.translateOrRaw(r, onePasswordDisplayGroupLabel(g)),
			ItemID:      full.ID,
			ItemTitle:   full.Title,
			Suggestions: mapped,
		})
	}
	writeJSON(w, http.StatusOK, onePasswordDiscoverResponse{
		VaultID: vaultID,
		Matches: matches,
	})
}

type onePasswordBindBulkRequest struct {
	LoginVault string            `json:"login_vault"`
	Bindings   map[string]string `json:"bindings"`
}

// onePasswordBindBulk atomically saves validated op:// bindings for eligible
// platform and integration fields and triggers a single restart.
func (s *server) onePasswordBindBulk(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOnePasswordBodyBytes)
	var req onePasswordBindBulkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Check the highlighted settings. Nothing was changed."))
		return
	}
	if len(req.Bindings) == 0 {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Select at least one binding to apply."))
		return
	}
	changes := make(map[string]*string, len(req.Bindings))
	touchedPlatforms := map[string]bool{}
	for name, rawRef := range req.Bindings {
		name = strings.TrimSpace(name)
		ref := strings.TrimSpace(rawRef)
		if name == "HUNTDECK_PASSWORD" || !isAllowedBulkBindField(name) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Enter a valid 1Password op:// reference and configure 1Password first."))
			return
		}
		if _, err := onepassword.ParseReference(ref); err != nil {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Enter a valid 1Password op:// reference and configure 1Password first."))
			return
		}
		val := ref
		changes[name] = &val
		if mf, ok := config.ManagedField(name); ok && isAccountPlatform(mf.Group) {
			touchedPlatforms[mf.Group] = true
		}
	}
	if req.LoginVault != "" {
		if !s.verifyPlatformLogins(r, cfg.OnePassword, req, touchedPlatforms) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not verify the new 1Password references; local values were kept."))
			return
		}
		for _, f := range config.Editable {
			if touchedPlatforms[f.Group] && strings.HasSuffix(f.Name, "_PUBLIC_ONLY") {
				v := "false"
				changes[f.Name] = &v
			}
		}
	}
	if err := s.Accounts.Save(r.Context(), changes); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "The settings could not be saved. Try again in a moment."))
		return
	}
	for pf := range touchedPlatforms {
		_ = s.Accounts.PollAfterRestart(r.Context(), pf)
	}
	if s.Restart != nil {
		s.Restart.Restart(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"saved":   len(req.Bindings),
		"pending": true,
	})
}

type onePasswordExportGroupRequest struct {
	Group   string `json:"group"`
	VaultID string `json:"vault_id"`
}

// onePasswordExportGroup copies a platform or integration group's locally saved
// secrets into 1Password via UpsertItem, verifies every new op:// reference
// resolves, and then atomically replaces the local values with those op:// refs.
func (s *server) onePasswordExportGroup(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOnePasswordBodyBytes)
	var req onePasswordExportGroupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not move local secrets to 1Password."))
		return
	}
	group := strings.TrimSpace(req.Group)
	if !isOnePasswordBindableGroup(group) {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not move local secrets to 1Password."))
		return
	}
	src, _, err := s.Accounts.Source(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not load 1Password settings."))
		return
	}

	var writeFields []onepassword.ItemWriteField
	fieldNames := make([]string, 0)
	localSecrets := make([]string, 0)
	for _, name := range onepassword.GroupBindableFields(group) {
		mf, exists := config.ManagedField(name)
		if !exists {
			continue
		}
		val, found := src.Lookup(mf)
		val = strings.TrimSpace(val)
		if !found || val == "" || onepassword.IsReference(val) {
			continue
		}
		wf := exportFieldSpec(mf, val)
		writeFields = append(writeFields, wf)
		fieldNames = append(fieldNames, name)
		localSecrets = append(localSecrets, val)
	}
	if len(writeFields) == 0 {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "No local secrets to move for this connection."))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordWriteTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, append(localSecrets, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal())...))
		return
	}
	defer closeFn()

	vaultID := strings.TrimSpace(req.VaultID)
	if vaultID == "" {
		vaults, err := client.ListVaults(ctx)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, append(localSecrets, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal())...))
			return
		}
		vaultID = resolveDefaultVaultID(vaults, cfg.OnePassword.Vault)
		if vaultID == "" {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "No accessible 1Password vaults were found."))
			return
		}
	}

	syncTag := onepassword.SyncTag("group", group)
	category := "LOGIN"
	if !isAccountPlatform(group) {
		category = "API_CREDENTIAL"
	}
	item, created, err := onepassword.UpsertItem(ctx, client, onepassword.ItemWriteParams{
		VaultID:  vaultID,
		Title:    fmt.Sprintf("[HuntDeck] %s", onePasswordDisplayGroupLabel(group)),
		Category: category,
		Tags:     []string{"huntdeck", "huntdeck-group", "group:" + group, syncTag},
		Fields:   writeFields,
	}, syncTag)
	if err != nil {
		if onepassword.IsWriteDenied(err) {
			writeJSONError(w, http.StatusForbidden, s.translateOrRaw(r, "This 1Password token does not have write permission for the selected vault. Grant write access on a dedicated vault and try again."))
			return
		}
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, append(localSecrets, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal())...))
		return
	}

	// Build immutable op:// references from the returned item fields and verify
	// every single reference resolves BEFORE replacing any local value.
	changes := make(map[string]*string, len(fieldNames))
	refsToVerify := make([]string, 0, len(fieldNames))
	for i, fieldName := range fieldNames {
		wf := writeFields[i]
		var ref string
		for _, rf := range item.Fields {
			if (wf.ID != "" && rf.ID == wf.ID) || strings.EqualFold(rf.Title, wf.Title) || strings.EqualFold(rf.Label, wf.Title) {
				if rf.ID != "" {
					ref = onepassword.BindingReference(vaultID, item.ID, group, rf)
				}
				break
			}
		}
		if ref == "" {
			writeJSONError(w, http.StatusBadGateway, s.translateOrRaw(r, "Could not verify the new 1Password references; local values were kept."))
			return
		}
		changes[fieldName] = &ref
		refsToVerify = append(refsToVerify, ref)
	}
	vals, errs := onepassword.ResolveAll(ctx, client, refsToVerify)
	allNonEmpty := len(errs) == 0 && len(vals) == len(refsToVerify)
	if allNonEmpty {
		for _, ref := range refsToVerify {
			if strings.TrimSpace(vals[ref]) == "" {
				allNonEmpty = false
				break
			}
		}
	}
	if !allNonEmpty {
		writeJSONError(w, http.StatusBadGateway, s.translateOrRaw(r, "Could not verify the new 1Password references; local values were kept."))
		return
	}
	if err := s.Accounts.Save(r.Context(), changes); err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "The settings could not be saved. Try again in a moment."))
		return
	}
	if isAccountPlatform(group) {
		_ = s.Accounts.PollAfterRestart(r.Context(), group)
	}
	if s.Restart != nil {
		s.Restart.Restart(false)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"created":    created,
		"item_title": item.Title,
		"bound":      len(changes),
		"pending":    true,
	})
}

func exportFieldSpec(mf config.Field, val string) onepassword.ItemWriteField {
	wf := onepassword.ItemWriteField{
		ID:    strings.ToLower(mf.Name),
		Title: mf.Name,
		Type:  "concealed",
		Value: val,
	}
	switch {
	case strings.HasSuffix(mf.Name, "_TOTP_SECRET"):
		wf.Type = "totp"
		trimmed := strings.TrimSpace(val)
		if !strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
			secret := strings.ToUpper(strings.ReplaceAll(trimmed, " ", ""))
			wf.Value = "otpauth://totp/HuntDeck:" + url.PathEscape(onePasswordDisplayGroupLabel(mf.Group)) + "?secret=" + url.QueryEscape(secret) + "&issuer=HuntDeck"
		}
	case strings.HasSuffix(mf.Name, "_PASSWORD"):
		wf.ID = "password"
		wf.Purpose = "PASSWORD"
		wf.Title = "password"
		wf.Type = "concealed"
	case strings.HasSuffix(mf.Name, "_EMAIL"), strings.HasSuffix(mf.Name, "_ACCOUNT"):
		wf.ID = "username"
		wf.Purpose = "USERNAME"
		wf.Title = "username"
		wf.Type = "text"
	case !mf.Secret():
		wf.Type = "text"
	case strings.HasSuffix(mf.Name, "_URL"):
		wf.Type = "url"
	}
	return wf
}

func resolveTargetVaultID(ctx context.Context, client onepassword.Client, requested string, prefs ...string) (string, error) {
	if v := strings.TrimSpace(requested); v != "" {
		return v, nil
	}
	vaults, err := client.ListVaults(ctx)
	if err != nil {
		return "", err
	}
	for _, pref := range prefs {
		if id := resolveDefaultVaultID(vaults, pref); id != "" {
			return id, nil
		}
	}
	return resolveDefaultVaultID(vaults, ""), nil
}

type onePasswordEnvironmentsResponse struct {
	Supported    bool                      `json:"supported"`
	Environments []onepassword.Environment `json:"environments"`
	Count        int                       `json:"count"`
	Configured   string                    `json:"configured,omitempty"`
}

// onePasswordEnvironments lists accessible 1Password Environments (Service
// Account mode) without returning any secret values.
func (s *server) onePasswordEnvironments(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), onePasswordVaultsTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	defer closeFn()

	envClient, ok := client.(onepassword.EnvironmentClient)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "1Password Environments require Service Account mode."))
		return
	}
	envs, err := envClient.ListEnvironments(ctx)
	if err != nil {
		if errors.Is(err, onepassword.ErrEnvironmentsUnsupported) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "1Password Environments require Service Account mode."))
			return
		}
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	if envs == nil {
		envs = []onepassword.Environment{}
	}
	writeJSON(w, http.StatusOK, onePasswordEnvironmentsResponse{
		Supported:    true,
		Environments: envs,
		Count:        len(envs),
		Configured:   cfg.OnePassword.Environment,
	})
}

type onePasswordEnvPreviewKey struct {
	Name              string `json:"name"`
	Recognized        bool   `json:"recognized"`
	Group             string `json:"group,omitempty"`
	Label             string `json:"label,omitempty"`
	Concealed         bool   `json:"concealed"`
	OverriddenLocally bool   `json:"overridden_locally"`
}

type onePasswordEnvPreviewResponse struct {
	Environment string                     `json:"environment"`
	Total       int                        `json:"total"`
	Recognized  int                        `json:"recognized"`
	Keys        []onePasswordEnvPreviewKey `json:"keys"`
}

// onePasswordEnvPreview lists variable names and recognition status from a
// 1Password Environment using reveal=false; secret values are never returned.
func (s *server) onePasswordEnvPreview(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	envName := strings.TrimSpace(r.URL.Query().Get("environment"))
	if envName == "" {
		envName = strings.TrimSpace(cfg.OnePassword.Environment)
	}
	if envName == "" {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Choose a 1Password Environment first."))
		return
	}
	src, _, err := s.Accounts.Source(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not load 1Password settings."))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordItemsTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	defer closeFn()

	envClient, ok := client.(onepassword.EnvironmentClient)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "1Password Environments require Service Account mode."))
		return
	}
	secrets, err := envClient.ListEnvironmentSecrets(ctx, envName, false)
	if err != nil {
		if errors.Is(err, onepassword.ErrEnvironmentsUnsupported) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "1Password Environments require Service Account mode."))
			return
		}
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}

	keys := make([]onePasswordEnvPreviewKey, 0, len(secrets))
	recognized := 0
	for _, sec := range secrets {
		item := onePasswordEnvPreviewKey{
			Name:      sec.Name,
			Concealed: sec.Concealed,
		}
		if config.IsOnePasswordEnvironmentField(sec.Name) {
			if mf, found := config.EditableField(sec.Name); found {
				item.Recognized = true
				item.Group = mf.Group
				item.Label = s.translateOrRaw(r, mf.Label)
				if val, hasLocal := src.Lookup(mf); hasLocal && strings.TrimSpace(val) != "" {
					item.OverriddenLocally = true
				}
				recognized++
			}
		}
		keys = append(keys, item)
	}
	writeJSON(w, http.StatusOK, onePasswordEnvPreviewResponse{
		Environment: envName,
		Total:       len(keys),
		Recognized:  recognized,
		Keys:        keys,
	})
}

type onePasswordEnvExportRequest struct {
	Environment string `json:"environment"`
	ClearLocal  bool   `json:"clear_local"`
}

type onePasswordEnvExportResponse struct {
	OK           bool     `json:"ok"`
	Environment  string   `json:"environment"`
	Exported     int      `json:"exported"`
	ClearedLocal bool     `json:"cleared_local"`
	Pending      bool     `json:"pending"`
	Keys         []string `json:"keys"`
}

// onePasswordEnvExport pushes eligible local platform/integration settings
// (non-empty, non-op://) to a 1Password Environment, verifies the keys appear
// with reveal=false, and optionally clears those local fields.
func (s *server) onePasswordEnvExport(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOnePasswordBodyBytes)
	var req onePasswordEnvExportRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not export local secrets to 1Password Environment."))
			return
		}
	}
	envName := strings.TrimSpace(req.Environment)
	if envName == "" {
		envName = strings.TrimSpace(cfg.OnePassword.Environment)
	}
	if envName == "" {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Choose a 1Password Environment first."))
		return
	}
	src, _, err := s.Accounts.Source(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not load 1Password settings."))
		return
	}

	type exportEntry struct {
		name      string
		value     string
		concealed bool
	}
	var entries []exportEntry
	var redact []string
	for _, f := range config.Editable {
		if !config.IsOnePasswordEnvironmentField(f.Name) || (!f.Secret() && !isAllowedBulkBindField(f.Name)) {
			continue
		}
		val, found := src.Lookup(f)
		val = strings.TrimSpace(val)
		if !found || val == "" || onepassword.IsReference(val) {
			continue
		}
		entries = append(entries, exportEntry{
			name:      f.Name,
			value:     val,
			concealed: f.Secret(),
		})
		redact = append(redact, val)
	}
	if len(entries) == 0 {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "No eligible local secrets were found to export."))
		return
	}
	redact = append(redact, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal())

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordWriteTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, redact...))
		return
	}
	defer closeFn()

	envClient, ok := client.(onepassword.EnvironmentClient)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "1Password Environments require Service Account mode."))
		return
	}
	exportedNames := make([]string, 0, len(entries))
	for _, e := range entries {
		if err := envClient.UpsertEnvironmentSecret(ctx, envName, e.name, e.value, e.concealed); err != nil {
			if onepassword.IsWriteDenied(err) {
				writeJSONError(w, http.StatusForbidden, s.translateOrRaw(r, "This 1Password token does not have write permission for the selected Environment. Grant write access and try again."))
				return
			}
			if errors.Is(err, onepassword.ErrEnvironmentsUnsupported) {
				writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "1Password Environments require Service Account mode."))
				return
			}
			writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, redact...))
			return
		}
		exportedNames = append(exportedNames, e.name)
	}

	listed, err := envClient.ListEnvironmentSecrets(ctx, envName, false)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.translateOrRaw(r, "Could not verify exported keys in the 1Password Environment; local values were kept."))
		return
	}
	present := make(map[string]bool, len(listed))
	for _, sec := range listed {
		present[sec.Name] = true
	}
	for _, name := range exportedNames {
		if !present[name] {
			writeJSONError(w, http.StatusBadGateway, s.translateOrRaw(r, "Could not verify exported keys in the 1Password Environment; local values were kept."))
			return
		}
	}

	cleared := false
	if req.ClearLocal {
		changes := make(map[string]*string, len(exportedNames))
		for _, name := range exportedNames {
			changes[name] = new(string)
		}
		if err := s.Accounts.Save(r.Context(), changes); err != nil {
			writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Exported to 1Password, but local values could not be cleared."))
			return
		}
		cleared = true
		if s.Restart != nil {
			s.Restart.Restart(false)
		}
	}
	writeJSON(w, http.StatusOK, onePasswordEnvExportResponse{
		OK:           true,
		Environment:  envName,
		Exported:     len(exportedNames),
		ClearedLocal: cleared,
		Pending:      cleared,
		Keys:         exportedNames,
	})
}

type onePasswordSyncCredsRequest struct {
	VaultID  string `json:"vault_id"`
	Platform string `json:"platform"`
	Handle   string `json:"handle"`
}

type onePasswordSyncCredsResponse struct {
	OK      bool     `json:"ok"`
	VaultID string   `json:"vault_id,omitempty"`
	Total   int      `json:"total"`
	Created int      `json:"created"`
	Updated int      `json:"updated"`
	Failed  int      `json:"failed"`
	Errors  []string `json:"errors,omitempty"`
}

// onePasswordSyncCreds batch-upserts held program test credentials into a
// 1Password vault without ever returning secret values.
func (s *server) onePasswordSyncCreds(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.Accounts == nil || s.Store == nil || s.TestCredentials == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOnePasswordBodyBytes)
	var req onePasswordSyncCredsRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Could not save test credentials to 1Password."))
			return
		}
	}
	filterPlatform := strings.ToLower(strings.TrimSpace(req.Platform))
	filterHandle := strings.ToLower(strings.TrimSpace(req.Handle))

	progs, err := s.Store.HeldTestCredentialPrograms(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not read stored test credentials."))
		return
	}
	filtered := make([]struct {
		platform, handle, name, url string
	}, 0, len(progs))
	for _, p := range progs {
		if filterPlatform != "" && !strings.EqualFold(p.Platform, filterPlatform) {
			continue
		}
		if filterHandle != "" && !strings.EqualFold(p.Handle, filterHandle) {
			continue
		}
		filtered = append(filtered, struct{ platform, handle, name, url string }{
			platform: p.Platform,
			handle:   p.Handle,
			name:     p.Name,
			url:      p.URL,
		})
	}
	if len(filtered) == 0 {
		writeJSON(w, http.StatusOK, onePasswordSyncCredsResponse{OK: true})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordWriteTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	defer closeFn()

	vaultID, err := resolveTargetVaultID(ctx, client, req.VaultID, cfg.OnePassword.CredsVault, cfg.OnePassword.Vault)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	if vaultID == "" {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "No accessible 1Password vaults were found."))
		return
	}

	resp := onePasswordSyncCredsResponse{VaultID: vaultID}
	baseSecrets := []string{cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()}
	for _, p := range filtered {
		view, err := s.TestCredentials.Stored(ctx, p.platform, p.handle)
		if err != nil {
			resp.Total++
			resp.Failed++
			resp.Errors = append(resp.Errors, fmt.Sprintf("%s/%s: %s", p.platform, p.handle, s.translateOrRaw(r, "Could not read stored test credentials.")))
			continue
		}
		for _, cred := range view.Credentials {
			if !cred.Held || cred.Revoked || len(cred.Values) == 0 {
				continue
			}
			resp.Total++
			primaryUser, primaryPass := cred.Username, cred.Password
			if len(cred.Accounts) > 0 {
				if primaryUser == "" {
					primaryUser = cred.Accounts[0].Username
				}
				if primaryPass == "" {
					primaryPass = cred.Accounts[0].Password
				}
			}
			params, syncTag, credSecrets := onepassword.BuildTestCredentialItem(vaultID, onepassword.TestCredentialItemInput{
				Platform:     p.platform,
				Handle:       p.handle,
				ProgramName:  p.name,
				ProgramURL:   p.url,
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
			_, created, err := onepassword.UpsertItem(ctx, client, params, syncTag)
			if err != nil {
				if onepassword.IsWriteDenied(err) {
					writeJSONError(w, http.StatusForbidden, s.translateOrRaw(r, "This 1Password token does not have write permission for the selected vault. Grant write access on a dedicated vault and try again."))
					return
				}
				resp.Failed++
				redact := append(append([]string(nil), credSecrets...), baseSecrets...)
				resp.Errors = append(resp.Errors, fmt.Sprintf("%s/%s (%s): %s", p.platform, p.handle, cred.Scope, s.onePasswordErrorText(r, err, redact...)))
				continue
			}
			if created {
				resp.Created++
			} else {
				resp.Updated++
			}
		}
	}
	resp.OK = resp.Failed == 0
	writeJSON(w, http.StatusOK, resp)
}
