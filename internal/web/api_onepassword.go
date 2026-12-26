package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/store"
)

// apiOnePasswordStatusJSON is GET /api/v1/1password/status: metadata-only
// status and per-group storage summary. It never carries tokens, vault or
// Environment names/IDs, op:// references, or secret values.
type apiOnePasswordStatusJSON struct {
	State                string                    `json:"state"`
	Configured           bool                      `json:"configured"`
	Provider             string                    `json:"provider"`
	Connected            bool                      `json:"connected"`
	DefaultVaultSet      bool                      `json:"default_vault_set"`
	CredsVaultSet        bool                      `json:"creds_vault_set"`
	EnvironmentSet       bool                      `json:"environment_set"`
	AutoSyncCreds        bool                      `json:"auto_sync_creds"`
	BrowserExtension     bool                      `json:"browser_extension"`
	Bindings             int                       `json:"bindings"`
	LocalSecretGroups    int                       `json:"local_secret_groups"`
	HeldTestCredPrograms int                       `json:"held_test_cred_programs"`
	StartupErrors        []apiOnePasswordErrorJSON `json:"startup_errors"`
	Groups               []apiOnePasswordGroupJSON `json:"groups"`
}

type apiOnePasswordErrorJSON struct {
	Scope string `json:"scope"`
	Error string `json:"error"`
}

type apiOnePasswordGroupJSON struct {
	Scope        string `json:"scope"`
	Group        string `json:"group"`
	Storage      string `json:"storage"`
	Bindings     int    `json:"bindings"`
	LocalSecrets int    `json:"local_secrets"`
	Error        string `json:"error,omitempty"`
}

type apiOnePasswordVerifyJSON struct {
	OK      bool                           `json:"ok"`
	Total   int                            `json:"total"`
	Passed  int                            `json:"passed"`
	Failed  int                            `json:"failed"`
	Results []apiOnePasswordVerifyItemJSON `json:"results"`
}

type apiOnePasswordVerifyItemJSON struct {
	Scope string `json:"scope"`
	Group string `json:"group"`
	Field string `json:"field"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

var reOpRefRedaction = regexp.MustCompile(`op://[^\s"'` + "`" + `]+`)

func redactOnePasswordMetadata(msg string, secrets ...string) string {
	out := strings.TrimSpace(msg)
	for _, sec := range secrets {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return reOpRefRedaction.ReplaceAllString(out, "[REDACTED]")
}

func onePasswordStorageKind(bindings, localSecrets int) string {
	switch {
	case bindings > 0 && localSecrets > 0:
		return "mixed"
	case bindings > 0:
		return "1password"
	case localSecrets > 0:
		return "local"
	default:
		return "empty"
	}
}

func notifyLocalSecretCount(kind string, cfg notify.Config) int {
	count := 0
	check := func(val string) {
		val = strings.TrimSpace(val)
		if val != "" && !onepassword.IsReference(val) {
			count++
		}
	}
	switch kind {
	case store.NotifyDiscord:
		check(cfg.URL)
	case store.NotifyTelegram:
		check(cfg.Token)
	case store.NotifyWebhook:
		check(cfg.URL)
		check(cfg.Secret)
	case store.NotifyBark:
		check(cfg.DeviceKey)
	case store.NotifyServerChan:
		check(cfg.SendKey)
	}
	return count
}

func (s *server) collectOnePasswordStatus(ctx context.Context, includeHeldCreds bool) (apiOnePasswordStatusJSON, error) {
	out := apiOnePasswordStatusJSON{
		Connected:        s.OnePassword != nil,
		BrowserExtension: s.Chrome1PasswordExt,
		StartupErrors:    []apiOnePasswordErrorJSON{},
		Groups:           []apiOnePasswordGroupJSON{},
	}
	var secrets []string
	if s.Accounts != nil {
		cfg, err := s.Accounts.Config(ctx)
		if err != nil {
			return out, err
		}
		src, _, err := s.Accounts.Source(ctx)
		if err != nil {
			return out, err
		}
		out.Configured = cfg.OnePassword.Enabled() || s.OnePassword != nil
		out.Provider = cfg.OnePassword.Provider
		out.DefaultVaultSet = strings.TrimSpace(cfg.OnePassword.Vault) != ""
		out.CredsVaultSet = strings.TrimSpace(cfg.OnePassword.CredsVault) != ""
		out.EnvironmentSet = strings.TrimSpace(cfg.OnePassword.Environment) != ""
		out.AutoSyncCreds = cfg.OnePassword.AutoSyncCreds
		out.BrowserExtension = s.Chrome1PasswordExt || cfg.Chrome1PasswordExt
		secrets = append(secrets, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal(),
			cfg.OnePassword.Vault, cfg.OnePassword.CredsVault, cfg.OnePassword.Environment)

		for _, g := range allOnePasswordGroups {
			bindings, localSecrets := 0, 0
			for _, fieldName := range onepassword.GroupBindableFields(g) {
				mf, exists := config.ManagedField(fieldName)
				if !exists {
					continue
				}
				val, found := src.Lookup(mf)
				val = strings.TrimSpace(val)
				if !found || val == "" {
					continue
				}
				if onepassword.IsReference(val) {
					bindings++
				} else {
					localSecrets++
				}
			}
			out.Bindings += bindings
			if localSecrets > 0 {
				out.LocalSecretGroups++
			}
			var gErr string
			if raw := strings.TrimSpace(s.OnePasswordErrors[g]); raw != "" {
				gErr = redactOnePasswordMetadata(raw, secrets...)
			}
			out.Groups = append(out.Groups, apiOnePasswordGroupJSON{
				Scope:        "settings",
				Group:        g,
				Storage:      onePasswordStorageKind(bindings, localSecrets),
				Bindings:     bindings,
				LocalSecrets: localSecrets,
				Error:        gErr,
			})
		}
	} else {
		out.Configured = s.OnePassword != nil
	}

	if s.Store != nil {
		chans, err := s.Store.NotifyChannels(ctx)
		if err != nil {
			return out, err
		}
		for _, ch := range chans {
			if ch.ConfigUnreadable {
				continue
			}
			nc := notify.ParseConfig(ch.Config)
			bindings := len(nc.OnePasswordRefs(ch.Kind))
			localSecrets := notifyLocalSecretCount(ch.Kind, nc)
			out.Bindings += bindings
			if localSecrets > 0 {
				out.LocalSecretGroups++
			}
			var gErr string
			if raw := strings.TrimSpace(s.OnePasswordErrors["notify:"+ch.Name]); raw != "" {
				gErr = redactOnePasswordMetadata(raw, secrets...)
			}
			out.Groups = append(out.Groups, apiOnePasswordGroupJSON{
				Scope:        "notify",
				Group:        ch.Name,
				Storage:      onePasswordStorageKind(bindings, localSecrets),
				Bindings:     bindings,
				LocalSecrets: localSecrets,
				Error:        gErr,
			})
		}
		if includeHeldCreds {
			held, err := s.Store.HeldTestCredentialPrograms(ctx)
			if err != nil {
				return out, err
			}
			out.HeldTestCredPrograms = len(held)
		}
	}

	if len(s.OnePasswordErrors) > 0 {
		keys := make([]string, 0, len(s.OnePasswordErrors))
		for k := range s.OnePasswordErrors {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			out.StartupErrors = append(out.StartupErrors, apiOnePasswordErrorJSON{
				Scope: k,
				Error: redactOnePasswordMetadata(s.OnePasswordErrors[k], secrets...),
			})
		}
	}
	out.State = "not_configured"
	if out.Configured || len(out.StartupErrors) > 0 {
		_, key := s.onePasswordReadiness()
		out.State = accountStateCode(key)
	}
	if s.Restart != nil {
		if pending, _ := s.Restart.Pending(ctx); pending {
			out.State = "waiting_to_apply"
		}
	}
	return out, nil
}

// apiOnePasswordStatus serves GET /api/v1/1password/status with metadata only.
func (s *server) apiOnePasswordStatus(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	out, err := s.collectOnePasswordStatus(r.Context(), true)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// apiOnePasswordVerify serves POST /api/v1/1password/verify: a batched
// ResolveAll health check across app_settings and notify_channels that never
// exposes secret values or raw op:// references.
func (s *server) apiOnePasswordVerify(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	if s.Accounts == nil {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Configure 1Password before browsing vaults."))
		return
	}
	cfg, err := s.Accounts.Config(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	if !cfg.OnePassword.Enabled() {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Configure 1Password before browsing vaults."))
		return
	}

	selected, ok := accountSelector(r)
	// This endpoint takes its selector in the URL. Never mistake a misplaced
	// body selector for a request to spend quota on all bindings.
	body, bodyErr := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	var empty map[string]json.RawMessage
	if bodyErr != nil || (len(bytes.TrimSpace(body)) > 0 && (json.Unmarshal(body, &empty) != nil || empty == nil || len(empty) > 0)) {
		writeJSONError(w, http.StatusBadRequest, "use the platform query parameter")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "expected one built-in platform")
		return
	}
	type target struct {
		scope, group, field, ref string
	}
	var targets []target
	src, _, err := s.Accounts.Source(r.Context())
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	for _, g := range allOnePasswordGroups {
		if selected != "" && g != selected {
			continue
		}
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
	if selected == "" && s.Store != nil {
		chans, err := s.Store.NotifyChannels(r.Context())
		if err != nil {
			s.apiServerError(w, r, err)
			return
		}
		for _, ch := range chans {
			if ch.ConfigUnreadable {
				continue
			}
			for _, nr := range notify.ParseConfig(ch.Config).OnePasswordRefs(ch.Kind) {
				targets = append(targets, target{scope: "notify", group: ch.Name, field: nr.Field, ref: nr.Ref})
			}
		}
	}

	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, apiOnePasswordVerifyJSON{OK: true, Results: []apiOnePasswordVerifyItemJSON{}})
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
	results := make([]apiOnePasswordVerifyItemJSON, 0, len(targets))
	passed, failed := 0, 0
	for _, t := range targets {
		if rerr, isErr := errs[t.ref]; isErr {
			failed++
			results = append(results, apiOnePasswordVerifyItemJSON{
				Scope: t.scope,
				Group: t.group,
				Field: t.field,
				OK:    false,
				Error: s.onePasswordErrorText(r, rerr, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal(), t.ref),
			})
			continue
		}
		if value, hasVal := vals[t.ref]; !hasVal || value == "" {
			failed++
			results = append(results, apiOnePasswordVerifyItemJSON{
				Scope: t.scope,
				Group: t.group,
				Field: t.field,
				OK:    false,
				Error: s.translateOrRaw(r, "1Password returned an empty value for this reference."),
			})
			continue
		}
		passed++
		results = append(results, apiOnePasswordVerifyItemJSON{
			Scope: t.scope,
			Group: t.group,
			Field: t.field,
			OK:    true,
		})
	}
	writeJSON(w, http.StatusOK, apiOnePasswordVerifyJSON{
		OK:      failed == 0,
		Total:   len(targets),
		Passed:  passed,
		Failed:  failed,
		Results: results,
	})
}
