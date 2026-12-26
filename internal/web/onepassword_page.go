package web

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/notify"
	"github.com/mdpsec/huntdeck/internal/onepassword"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

type opStartupError struct {
	Group string
	Label string
	Error string
	URL   string
}

type opInventoryRow struct {
	Scope        string // "platform", "integration", or "notify"
	Group        string
	Label        string
	URL          string
	StorageKey   string
	StorageClass string
	OpRefs       int
	LocalCount   int
	HealthKey    string
	HealthClass  string
	Error        string
	CanExport    bool
	IsPlatform   bool
}

type onePasswordHubData struct {
	Configured        bool
	KeyUnavailable    bool
	Unreadable        bool
	Restart           *restartState
	ConnectionKey     string
	ConnectionState   string
	ProviderKey       string
	EnvSupported      bool
	Environment       string
	CredsVault        string
	AutoSyncCreds     bool
	OPRefCount        int
	LocalSecretGroups int
	HeldCredsCount    int
	ExtensionEnabled  bool
	StartupErrors     []opStartupError
	FormFields        []accountField
	Inventory         []opInventoryRow
}

// Use the same local readiness signal for the hub and Accounts. Only an
// explicit connection test should contact the vault to verify access.
func (s *server) onePasswordReadiness() (state, key string) {
	switch {
	case len(s.OnePasswordErrors) > 0:
		return "failed", "Needs attention"
	case s.OnePassword != nil:
		return "ok", "Ready"
	default:
		return "", "Saved"
	}
}

func (s *server) onePasswordPage(w http.ResponseWriter, r *http.Request) {
	if s.ReadOnly {
		http.NotFound(w, r)
		return
	}
	s.renderOnePasswordPage(w, r, http.StatusOK, "")
}

func (s *server) renderOnePasswordPage(w http.ResponseWriter, r *http.Request, status int, flashErr string) {
	ctx := r.Context()
	d := onePasswordHubData{
		ConnectionKey:    "Not configured",
		ProviderKey:      "Service Account",
		EnvSupported:     true,
		ExtensionEnabled: s.Chrome1PasswordExt,
	}

	var fields []overrides.FieldState
	if s.Accounts == nil {
		for _, f := range config.Editable {
			fields = append(fields, overrides.FieldState{Field: f, From: overrides.FromNone})
		}
	} else {
		var err error
		fields, err = s.accountFields(ctx)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if configurationStorageUnavailable(fields) {
		d.KeyUnavailable = true
		for i := range fields {
			fields[i].KeyUnavailable = true
		}
	}
	if s.Restart != nil {
		if pending, runs := s.Restart.Pending(ctx); pending {
			d.Restart = &restartState{Waiting: runs, Return: "/1password"}
		}
	}

	draft := accountDraftFrom(ctx)
	orderedConnNames := []string{
		"HUNTDECK_1PASSWORD_PROVIDER",
		"HUNTDECK_1PASSWORD_TOKEN",
		"HUNTDECK_1PASSWORD_URL",
		"HUNTDECK_1PASSWORD_VAULT",
		"HUNTDECK_1PASSWORD_ENVIRONMENT",
		"HUNTDECK_1PASSWORD_CREDS_VAULT",
		"HUNTDECK_1PASSWORD_AUTO_SYNC_CREDS",
		"HUNTDECK_1PASSWORD_PROXY",
	}
	fieldByName := make(map[string]overrides.FieldState, len(fields))
	for _, f := range fields {
		fieldByName[f.Name] = f
		if f.Group == config.GroupOnePassword {
			d.Unreadable = d.Unreadable || f.Unreadable
			d.KeyUnavailable = d.KeyUnavailable || f.KeyUnavailable
		}
	}
	for _, name := range orderedConnNames {
		if f, ok := fieldByName[name]; ok {
			d.FormFields = append(d.FormFields, fieldView(f, draft))
		}
	}

	d.Configured = connectionConfigured(config.GroupOnePassword, d.FormFields) || s.onePasswordConfigured(ctx)
	if s.Accounts != nil {
		if cfg, err := s.Accounts.Config(ctx); err == nil {
			if strings.EqualFold(cfg.OnePassword.Provider, "connect") {
				d.ProviderKey = "Connect server"
				d.EnvSupported = false
			} else {
				d.ProviderKey = "Service Account"
				d.EnvSupported = true
			}
			d.Environment = cfg.OnePassword.Environment
			d.CredsVault = cfg.OnePassword.CredsVault
			d.AutoSyncCreds = cfg.OnePassword.AutoSyncCreds
		}
	}
	switch {
	case d.KeyUnavailable:
		d.ConnectionState, d.ConnectionKey = "failed", "Configuration unavailable"
	case d.Unreadable:
		d.ConnectionState, d.ConnectionKey = "failed", "Needs attention"
	case d.Restart != nil:
		d.ConnectionKey = "Waiting to apply"
	case d.Configured || len(s.OnePasswordErrors) > 0:
		d.ConnectionState, d.ConnectionKey = s.onePasswordReadiness()
	}
	if len(s.OnePasswordErrors) > 0 {
		keys := make([]string, 0, len(s.OnePasswordErrors))
		for k := range s.OnePasswordErrors {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			msg := strings.TrimSpace(s.OnePasswordErrors[k])
			if msg == "" {
				continue
			}
			targetURL := "/settings?tab=accounts#acct-" + k
			switch k {
			case config.GroupAI:
				targetURL = "/llm"
			case config.GroupHuntMail:
				targetURL = "/email/setup#acct-huntmail"
			}
			d.StartupErrors = append(d.StartupErrors, opStartupError{
				Group: k,
				Label: onePasswordDisplayGroupLabel(k),
				Error: msg,
				URL:   targetURL,
			})
		}
	}

	if s.Store != nil {
		if progs, err := s.Store.HeldTestCredentialPrograms(ctx); err == nil {
			for _, p := range progs {
				d.HeldCredsCount += p.HeldCount
			}
		}
	}

	for _, g := range allOnePasswordGroups {
		bindable := onepassword.GroupBindableFields(g)
		opRefs, localCount := 0, 0
		hasUnreadable := false
		for _, name := range bindable {
			f, ok := fieldByName[name]
			if !ok {
				continue
			}
			if f.Unreadable {
				hasUnreadable = true
			}
			if f.FromOnePassword {
				opRefs++
			} else if f.Set && !f.Unreadable && !f.KeyUnavailable {
				localCount++
			}
		}
		d.OPRefCount += opRefs
		if localCount > 0 {
			d.LocalSecretGroups++
		}
		row := opInventoryRow{
			Scope:      "integration",
			Group:      g,
			Label:      onePasswordDisplayGroupLabel(g),
			URL:        opInventoryURL(g),
			OpRefs:     opRefs,
			LocalCount: localCount,
			IsPlatform: slices.Contains(accountPlatforms, g),
			CanExport:  d.Configured && !d.KeyUnavailable && localCount > 0,
		}
		if row.IsPlatform {
			row.Scope = "platform"
		}
		switch {
		case opRefs > 0 && localCount > 0:
			row.StorageKey, row.StorageClass = "Mixed", "warn"
		case opRefs > 0:
			row.StorageKey, row.StorageClass = "1Password", "ok"
		case localCount > 0:
			row.StorageKey, row.StorageClass = "Local", ""
		default:
			row.StorageKey, row.StorageClass = "Not set", ""
		}
		if errMsg := strings.TrimSpace(s.OnePasswordErrors[g]); errMsg != "" {
			row.HealthKey, row.HealthClass, row.Error = "Error", "failed", errMsg
		} else if hasUnreadable {
			row.HealthKey, row.HealthClass = "Needs attention", "failed"
		} else if opRefs > 0 || localCount > 0 {
			row.HealthKey, row.HealthClass = "Ready", "ok"
		} else {
			row.HealthKey, row.HealthClass = "Idle", ""
		}
		d.Inventory = append(d.Inventory, row)
	}

	if s.Store != nil {
		if chans, err := s.Store.NotifyChannels(ctx); err == nil {
			for _, ch := range chans {
				refs := 0
				localCnt := 0
				if !ch.ConfigUnreadable {
					pc := notify.ParseConfig(ch.Config)
					opRefs := pc.OnePasswordRefs(ch.Kind)
					refs = len(opRefs)
					localCnt = countLocalNotifySecrets(ch.Kind, pc)
				}
				d.OPRefCount += refs
				if localCnt > 0 {
					d.LocalSecretGroups++
				}
				row := opInventoryRow{
					Scope:      "notify",
					Group:      fmt.Sprintf("notify-%d", ch.ID),
					Label:      ch.Name,
					URL:        fmt.Sprintf("/settings/notifications/%d", ch.ID),
					OpRefs:     refs,
					LocalCount: localCnt,
				}
				switch {
				case refs > 0 && localCnt > 0:
					row.StorageKey, row.StorageClass = "Mixed", "warn"
				case refs > 0:
					row.StorageKey, row.StorageClass = "1Password", "ok"
				case localCnt > 0:
					row.StorageKey, row.StorageClass = "Local", ""
				default:
					row.StorageKey, row.StorageClass = "Not set", ""
				}
				if ch.ConfigUnreadable {
					row.HealthKey, row.HealthClass = "Needs attention", "failed"
				} else if !ch.Enabled {
					row.HealthKey, row.HealthClass = "Paused", ""
				} else {
					row.HealthKey, row.HealthClass = "Ready", "ok"
				}
				d.Inventory = append(d.Inventory, row)
			}
		}
	}

	s.render(w, r, status, "onepassword", pageData{
		Title:    "1Password",
		Nav:      "onepassword",
		FlashErr: flashErr,
		Data:     d,
	})
}

func opInventoryURL(group string) string {
	switch group {
	case config.GroupAI:
		return "/llm"
	case config.GroupHuntMail:
		return "/email/setup#acct-huntmail"
	default:
		return "/settings?tab=accounts#acct-" + group
	}
}

func countLocalNotifySecrets(kind string, cfg notify.Config) int {
	return notifyLocalSecretCount(kind, cfg)
}
