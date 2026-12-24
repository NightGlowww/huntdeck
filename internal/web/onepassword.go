package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/onepassword"
)

const (
	onePasswordTestTimeout   = 12 * time.Second
	onePasswordVaultsTimeout = 10 * time.Second
	onePasswordItemsTimeout  = 12 * time.Second
	onePasswordFieldTimeout  = 12 * time.Second
	maxOnePasswordBodyBytes  = 32 << 10
)

type onePasswordStatus struct {
	OK       bool
	Vaults   int
	Provider string
	Problem  string
}

type onePasswordTestRequest struct {
	Provider      *string `json:"HUNTDECK_1PASSWORD_PROVIDER"`
	Token         *string `json:"HUNTDECK_1PASSWORD_TOKEN"`
	URL           *string `json:"HUNTDECK_1PASSWORD_URL"`
	Vault         *string `json:"HUNTDECK_1PASSWORD_VAULT"`
	Proxy         *string `json:"HUNTDECK_1PASSWORD_PROXY"`
	Environment   *string `json:"HUNTDECK_1PASSWORD_ENVIRONMENT"`
	CredsVault    *string `json:"HUNTDECK_1PASSWORD_CREDS_VAULT"`
	AutoSyncCreds *string `json:"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS"`
	ClearToken    string  `json:"clear_HUNTDECK_1PASSWORD_TOKEN"`
	ClearProxy    string  `json:"clear_HUNTDECK_1PASSWORD_PROXY"`
}

type onePasswordTestResponse struct {
	OK           bool                      `json:"ok"`
	Vaults       []onepassword.Vault       `json:"vaults,omitempty"`
	Count        int                       `json:"count"`
	Environments []onepassword.Environment `json:"environments,omitempty"`
	EnvCount     int                       `json:"env_count"`
	Error        string                    `json:"error,omitempty"`
}

type onePasswordVaultsResponse struct {
	Vaults       []onepassword.Vault `json:"vaults"`
	DefaultVault string              `json:"default_vault"`
}

type onePasswordItemView struct {
	ID          string   `json:"id"`
	VaultID     string   `json:"vault_id"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	URLs        []string `json:"urls,omitempty"`
	Recommended bool     `json:"recommended"`
}

type onePasswordItemsResponse struct {
	VaultID string                `json:"vault_id"`
	Items   []onePasswordItemView `json:"items"`
}

type onePasswordFieldView struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Label        string `json:"label,omitempty"`
	Type         string `json:"type"`
	SectionTitle string `json:"section_title,omitempty"`
	OpRef        string `json:"op_ref,omitempty"`
}

type onePasswordItemFieldsResponse struct {
	ItemTitle    string                        `json:"item_title"`
	TargetFields []string                      `json:"target_fields"`
	Suggestions  []onepassword.FieldSuggestion `json:"suggestions"`
	Fields       []onePasswordFieldView        `json:"fields"`
}

func (s *server) onePasswordConfigured(ctx context.Context) bool {
	if s.ReadOnly {
		return false
	}
	if s.OnePassword != nil {
		return true
	}
	if s.Accounts == nil {
		return false
	}
	cfg, err := s.Accounts.Config(ctx)
	return err == nil && cfg.OnePassword.Enabled()
}

func onePasswordConfigEqual(a, b config.OnePassword) bool {
	return a.Provider == b.Provider &&
		a.Token.Reveal() == b.Token.Reveal() &&
		a.URL == b.URL &&
		a.Vault == b.Vault &&
		a.Proxy.Reveal() == b.Proxy.Reveal() &&
		a.Environment == b.Environment &&
		a.CredsVault == b.CredsVault &&
		a.AutoSyncCreds == b.AutoSyncCreds
}

func (s *server) onePasswordClientFor(ctx context.Context, cfg config.OnePassword) (onepassword.Client, func(), error) {
	if s.OnePassword != nil && s.Accounts != nil {
		if savedCfg, err := s.Accounts.Config(ctx); err == nil && onePasswordConfigEqual(cfg, savedCfg.OnePassword) {
			return s.OnePassword, func() {}, nil
		}
	}
	var (
		client onepassword.Client
		err    error
	)
	if s.OnePasswordFactory != nil {
		client, err = s.OnePasswordFactory(ctx, cfg)
	} else {
		client, err = onepassword.New(ctx, onepassword.Options{
			Provider:           cfg.Provider,
			Token:              cfg.Token.Reveal(),
			URL:                cfg.URL,
			Vault:              cfg.Vault,
			Proxy:              cfg.Proxy.Reveal(),
			IntegrationVersion: s.Version,
		})
	}
	if err != nil {
		return nil, func() {}, err
	}
	return client, func() { _ = client.Close() }, nil
}

func (s *server) onePasswordReady(w http.ResponseWriter, r *http.Request) (config.Config, bool) {
	if s.ReadOnly || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return config.Config{}, false
	}
	w.Header().Set("Cache-Control", "no-store")
	cfg, err := s.Accounts.Config(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, s.translateOrRaw(r, "Could not load 1Password settings."))
		return config.Config{}, false
	}
	if !cfg.OnePassword.Enabled() {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Configure 1Password before browsing vaults."))
		return config.Config{}, false
	}
	return cfg, true
}

func (s *server) onePasswordTest(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, maxOnePasswordBodyBytes)

	overlay, secrets, err := parseOnePasswordTestOverlay(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, onePasswordTestResponse{
			OK:    false,
			Error: s.translateOrRaw(r, "Check the 1Password connection settings and try again."),
		})
		return
	}

	src, _, err := s.Accounts.Source(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, onePasswordTestResponse{
			OK:    false,
			Error: s.translateOrRaw(r, "Could not load 1Password settings."),
		})
		return
	}
	if len(overlay) > 0 {
		src = src.Overlay(overlay)
	}
	cfg, err := config.Load(src)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, onePasswordTestResponse{
			OK:    false,
			Error: s.onePasswordErrorText(r, err, secrets...),
		})
		return
	}
	if !cfg.OnePassword.Enabled() {
		writeJSON(w, http.StatusBadRequest, onePasswordTestResponse{
			OK:    false,
			Error: s.translateOrRaw(r, "Enter a 1Password access token before testing the connection."),
		})
		return
	}
	secrets = append(secrets, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal())

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordTestTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, onePasswordTestResponse{
			OK:    false,
			Error: s.onePasswordErrorText(r, err, secrets...),
		})
		return
	}
	defer closeFn()

	vaults, vaultErr := client.ListVaults(ctx)
	var (
		envs   []onepassword.Environment
		envErr error
	)
	if envClient, ok := client.(onepassword.EnvironmentClient); ok {
		envs, envErr = envClient.ListEnvironments(ctx)
		if envErr != nil {
			envs = nil
		}
	}
	if vaultErr != nil {
		if envErr == nil && len(envs) > 0 {
			writeJSON(w, http.StatusOK, onePasswordTestResponse{
				OK:           true,
				Vaults:       []onepassword.Vault{},
				Count:        0,
				Environments: envs,
				EnvCount:     len(envs),
			})
			return
		}
		writeJSON(w, http.StatusBadGateway, onePasswordTestResponse{
			OK:    false,
			Error: s.onePasswordErrorText(r, vaultErr, secrets...),
		})
		return
	}
	if vaults == nil {
		vaults = []onepassword.Vault{}
	}
	resp := onePasswordTestResponse{
		OK:       true,
		Vaults:   vaults,
		Count:    len(vaults),
		EnvCount: len(envs),
	}
	if len(envs) > 0 {
		resp.Environments = envs
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) onePasswordSync(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly || s.Accounts == nil {
		writeJSONError(w, http.StatusNotFound, "not available")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	cfg, err := s.Accounts.Config(r.Context())
	if err != nil || !cfg.OnePassword.Enabled() {
		msg := s.translateOrRaw(r, "Configure 1Password before syncing.")
		if wantsAccountJSON(r) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": msg})
			return
		}
		s.renderSettings(w, r, http.StatusBadRequest, "Configure 1Password before syncing.")
		return
	}
	if s.Restart != nil {
		s.Restart.Restart(false)
	}
	if wantsAccountJSON(r) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "pending": true})
		return
	}
	if r.PostFormValue("next") == "/1password" || r.URL.Query().Get("next") == "/1password" {
		http.Redirect(w, r, "/1password?msg=accounts-reconnecting", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?tab=accounts&msg=accounts-reconnecting#acct-onepassword", http.StatusSeeOther)
}

func (s *server) onePasswordVaults(w http.ResponseWriter, r *http.Request) {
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

	vaults, err := client.ListVaults(ctx)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	if vaults == nil {
		vaults = []onepassword.Vault{}
	}
	writeJSON(w, http.StatusOK, onePasswordVaultsResponse{
		Vaults:       vaults,
		DefaultVault: cfg.OnePassword.Vault,
	})
}

func (s *server) onePasswordItems(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	vaultID := strings.TrimSpace(r.URL.Query().Get("vault"))
	groupName := strings.TrimSpace(r.URL.Query().Get("group"))
	if groupName == "" {
		groupName = strings.TrimSpace(r.URL.Query().Get("platform"))
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordItemsTimeout)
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

	rawItems, err := client.ListItems(ctx, vaultID)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	keywords := onepassword.GroupKeywords(groupName)
	items := make([]onePasswordItemView, 0, len(rawItems))
	for _, it := range rawItems {
		if query != "" && !itemMatchesQuery(it, query) {
			continue
		}
		items = append(items, onePasswordItemView{
			ID:          it.ID,
			VaultID:     it.VaultID,
			Title:       it.Title,
			Category:    it.Category,
			URLs:        it.URLs,
			Recommended: itemMatchesKeywords(it, keywords),
		})
	}
	slices.SortStableFunc(items, func(a, b onePasswordItemView) int {
		if a.Recommended == b.Recommended {
			return 0
		}
		if a.Recommended {
			return -1
		}
		return 1
	})
	writeJSON(w, http.StatusOK, onePasswordItemsResponse{
		VaultID: vaultID,
		Items:   items,
	})
}

func (s *server) onePasswordItemFields(w http.ResponseWriter, r *http.Request) {
	cfg, ok := s.onePasswordReady(w, r)
	if !ok {
		return
	}
	vaultID := strings.TrimSpace(r.URL.Query().Get("vault"))
	itemID := strings.TrimSpace(r.URL.Query().Get("item"))
	groupName := strings.TrimSpace(r.URL.Query().Get("group"))
	if groupName == "" {
		groupName = strings.TrimSpace(r.URL.Query().Get("platform"))
	}
	if vaultID == "" || itemID == "" {
		writeJSONError(w, http.StatusBadRequest, s.translateOrRaw(r, "Choose a 1Password vault and item first."))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), onePasswordFieldTimeout)
	defer cancel()
	client, closeFn, err := s.onePasswordClientFor(ctx, cfg.OnePassword)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	defer closeFn()

	item, err := client.GetItem(ctx, vaultID, itemID)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, s.onePasswordErrorText(r, err, cfg.OnePassword.Token.Reveal(), cfg.OnePassword.Proxy.Reveal()))
		return
	}
	targetFields := onepassword.GroupBindableFields(groupName)
	if targetFields == nil {
		targetFields = []string{}
	}
	suggestions := onepassword.SuggestGroupBindings(vaultID, item, groupName)
	if suggestions == nil {
		suggestions = []onepassword.FieldSuggestion{}
	}
	fields := make([]onePasswordFieldView, 0, len(item.Fields))
	for _, f := range item.Fields {
		view := onePasswordFieldView{
			ID:           f.ID,
			Title:        f.Title,
			Label:        f.Label,
			Type:         f.Type,
			SectionTitle: f.SectionTitle,
		}
		if f.ID != "" {
			view.OpRef = onepassword.BuildReference(vaultID, itemID, f.ID)
		}
		fields = append(fields, view)
	}
	writeJSON(w, http.StatusOK, onePasswordItemFieldsResponse{
		ItemTitle:    item.Title,
		TargetFields: targetFields,
		Suggestions:  suggestions,
		Fields:       fields,
	})
}

func parseOnePasswordTestOverlay(r *http.Request) (map[string]string, []string, error) {
	overlay := map[string]string{}
	var secrets []string
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "application/json") {
		var req onePasswordTestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, nil, err
		}
		if req.Provider != nil {
			overlay["HUNTDECK_1PASSWORD_PROVIDER"] = strings.TrimSpace(*req.Provider)
		}
		if req.URL != nil {
			rawURL := strings.TrimSpace(*req.URL)
			overlay["HUNTDECK_1PASSWORD_URL"] = rawURL
			if u, err := url.Parse(rawURL); err == nil && u.User != nil {
				if p, ok := u.User.Password(); ok && p != "" {
					secrets = append(secrets, p)
				}
			}
		}
		if req.Vault != nil {
			overlay["HUNTDECK_1PASSWORD_VAULT"] = strings.TrimSpace(*req.Vault)
		}
		if req.Environment != nil {
			overlay["HUNTDECK_1PASSWORD_ENVIRONMENT"] = strings.TrimSpace(*req.Environment)
		}
		if req.CredsVault != nil {
			overlay["HUNTDECK_1PASSWORD_CREDS_VAULT"] = strings.TrimSpace(*req.CredsVault)
		}
		if req.AutoSyncCreds != nil {
			overlay["HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS"] = strings.TrimSpace(*req.AutoSyncCreds)
		}
		if isClearFlag(req.ClearToken) {
			overlay["HUNTDECK_1PASSWORD_TOKEN"] = ""
		} else if req.Token != nil {
			if tok := strings.TrimSpace(*req.Token); tok != "" {
				overlay["HUNTDECK_1PASSWORD_TOKEN"] = tok
				secrets = append(secrets, tok)
			}
		}
		if isClearFlag(req.ClearProxy) {
			overlay["HUNTDECK_1PASSWORD_PROXY"] = ""
		} else if req.Proxy != nil {
			if proxy := strings.TrimSpace(*req.Proxy); proxy != "" {
				overlay["HUNTDECK_1PASSWORD_PROXY"] = proxy
				secrets = append(secrets, proxy)
			}
		}
		return overlay, secrets, nil
	}

	if err := r.ParseForm(); err != nil {
		return nil, nil, err
	}
	for _, name := range []string{
		"HUNTDECK_1PASSWORD_PROVIDER",
		"HUNTDECK_1PASSWORD_URL",
		"HUNTDECK_1PASSWORD_VAULT",
		"HUNTDECK_1PASSWORD_ENVIRONMENT",
		"HUNTDECK_1PASSWORD_CREDS_VAULT",
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS",
	} {
		if _, present := r.PostForm[name]; present {
			val := strings.TrimSpace(r.PostFormValue(name))
			overlay[name] = val
			if name == "HUNTDECK_1PASSWORD_URL" {
				if u, err := url.Parse(val); err == nil && u.User != nil {
					if p, ok := u.User.Password(); ok && p != "" {
						secrets = append(secrets, p)
					}
				}
			}
		}
	}
	for _, name := range []string{"HUNTDECK_1PASSWORD_TOKEN", "HUNTDECK_1PASSWORD_PROXY"} {
		if isClearFlag(r.PostFormValue("clear_" + name)) {
			overlay[name] = ""
			continue
		}
		if val := strings.TrimSpace(r.PostFormValue(name)); val != "" {
			overlay[name] = val
			secrets = append(secrets, val)
		}
	}
	return overlay, secrets, nil
}

func isClearFlag(v string) bool {
	v = strings.TrimSpace(v)
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

func resolveDefaultVaultID(vaults []onepassword.Vault, pref string) string {
	pref = strings.TrimSpace(pref)
	if pref != "" {
		for _, v := range vaults {
			if v.ID == pref || strings.EqualFold(v.Title, pref) {
				return v.ID
			}
		}
		return ""
	}
	if len(vaults) > 0 {
		return vaults[0].ID
	}
	return ""
}

func itemMatchesQuery(it onepassword.ItemSummary, q string) bool {
	if strings.Contains(strings.ToLower(it.Title), q) || strings.Contains(strings.ToLower(it.Category), q) {
		return true
	}
	for _, u := range it.URLs {
		if strings.Contains(strings.ToLower(u), q) {
			return true
		}
	}
	return false
}

func itemMatchesKeywords(it onepassword.ItemSummary, keywords []string) bool {
	if len(keywords) == 0 {
		return false
	}
	title := strings.ToLower(it.Title)
	for _, kw := range keywords {
		if strings.Contains(title, kw) {
			return true
		}
		for _, u := range it.URLs {
			if strings.Contains(strings.ToLower(u), kw) {
				return true
			}
		}
	}
	return false
}

func (s *server) onePasswordErrorText(r *http.Request, err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	raw := err.Error()
	for _, sec := range secrets {
		if sec != "" {
			raw = strings.ReplaceAll(raw, sec, "[REDACTED]")
		}
	}
	lower := strings.ToLower(raw)
	switch {
	case errors.Is(err, onepassword.ErrEnvironmentsUnsupported):
		return s.translateOrRaw(r, "1Password Environments require Service Account mode.")
	case errors.Is(err, onepassword.ErrWriteDenied):
		return s.translateOrRaw(r, "This 1Password token does not have write permission for the selected vault. Grant write access on a dedicated vault and try again.")
	case strings.Contains(lower, "huntdeck_1password_url") && strings.Contains(lower, "together"):
		return s.translateOrRaw(r, "Complete the related fields together.")
	case strings.Contains(lower, "huntdeck_1password_url"), strings.Contains(lower, "connect server url"):
		return s.translateOrRaw(r, "Enter a valid 1Password Connect server address.")
	case strings.Contains(lower, "proxy"):
		return s.translateOrRaw(r, "Enter a valid proxy address.")
	case strings.Contains(lower, "401"), strings.Contains(lower, "403"), strings.Contains(lower, "unauthorized"), strings.Contains(lower, "forbidden"):
		return s.translateOrRaw(r, "1Password rejected the token. Check its permissions and try again.")
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(lower, "timeout"), strings.Contains(lower, "deadline"):
		return s.translateOrRaw(r, "1Password did not respond in time. Check the network or proxy settings.")
	case strings.Contains(lower, "access token is required"):
		return s.translateOrRaw(r, "Enter a 1Password access token before testing the connection.")
	default:
		return fmt.Sprintf("%s", s.translateOrRaw(r, "Could not connect to 1Password. Check the connection settings and try again."))
	}
}
