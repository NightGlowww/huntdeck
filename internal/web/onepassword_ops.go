package web

import (
	"context"
	"encoding/json"
	"fmt"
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
	Bindings map[string]string `json:"bindings"`
}

// onePasswordBindBulk atomically saves validated op:// bindings for eligible
// platform and integration fields and triggers a single restart.
func (s *server) onePasswordBindBulk(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.onePasswordReady(w, r); !ok {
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
		"saved":   len(changes),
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
		var fieldID string
		for _, rf := range item.Fields {
			if (wf.ID != "" && rf.ID == wf.ID) || strings.EqualFold(rf.Title, wf.Title) || strings.EqualFold(rf.Label, wf.Title) {
				fieldID = rf.ID
				break
			}
		}
		if fieldID == "" {
			writeJSONError(w, http.StatusBadGateway, s.translateOrRaw(r, "Could not verify the new 1Password references; local values were kept."))
			return
		}
		ref := onepassword.BuildReference(vaultID, item.ID, fieldID)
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
