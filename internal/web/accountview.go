package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/huntmail/setup"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

// accountField adds presentation state without ever returning a secret value.
type accountField struct {
	overrides.FieldState
	Section                    string
	ErrorKey                   string
	Retype                     bool
	CanRemove                  bool
	HintKey                    string
	Options                    []accountOption
	Provider, PlaceholderKey   string
	Multiline, AdvancedControl bool
	OTPCode                    string
	OTPRemaining               int
	OTPPlatform                string
}

type accountDraft struct {
	Group   string
	Values  map[string]string
	Invalid map[string]string
	Retype  map[string]bool
	Method  string
}

type accountDraftKey struct{}
type accountFieldsKey struct{}

func (s *server) accountFields(ctx context.Context) ([]overrides.FieldState, error) {
	if fields, ok := ctx.Value(accountFieldsKey{}).([]overrides.FieldState); ok {
		return fields, nil
	}
	return s.Accounts.Fields(ctx)
}

func accountDraftFrom(ctx context.Context) *accountDraft {
	d, _ := ctx.Value(accountDraftKey{}).(*accountDraft)
	return d
}

func fieldView(f overrides.FieldState, draft *accountDraft) accountField {
	v := accountField{FieldState: f, Section: "connection", CanRemove: (!isAccountPlatform(f.Group) && f.Group != config.GroupHuntMail) || strings.HasSuffix(f.Name, "_TOTP_SECRET")}
	if strings.HasSuffix(f.Name, "_TOTP_SECRET") {
		v.HintKey = "Enter the setup key from your authenticator, not a changing six-digit code."
	}
	if isAccountPlatform(f.Group) {
		v.Section = acctSection(f.Name)
	}
	if draft != nil && draft.Group == f.Group {
		v.ErrorKey = draft.Invalid[f.Name]
		v.Retype = draft.Retype[f.Name] && !f.KeyUnavailable
		if v.Retype && v.ErrorKey == "" {
			v.ErrorKey = "Enter the new secret again; it was not saved."
		}
		if value, ok := draft.Values[f.Name]; ok && !f.Secret() {
			v.Value = value
		}
	}
	v.prepareControl()
	return v
}

func isConfiguredTOTPField(f accountField) bool {
	return f.Set && !f.Unreadable && !f.KeyUnavailable && strings.HasSuffix(f.Name, "_TOTP_SECRET")
}

func (s *server) populateAccountGroupOTPs(ctx context.Context, groups []accountGroup) {
	if s.ReadOnly || s.Accounts == nil || len(groups) == 0 {
		return
	}
	hasTOTP := false
	for i := range groups {
		if slicesHasConfiguredTOTP(groups[i].Fields) || slicesHasConfiguredTOTP(groups[i].TOTP) || slicesHasConfiguredTOTP(groups[i].Website) {
			hasTOTP = true
			break
		}
		for j := range groups[i].Modes {
			if slicesHasConfiguredTOTP(groups[i].Modes[j].Fields) {
				hasTOTP = true
				break
			}
		}
		if hasTOTP {
			break
		}
	}
	if !hasTOTP {
		return
	}
	snaps, err := s.Accounts.TOTPWidgets(ctx, time.Now())
	if err != nil || len(snaps) == 0 {
		return
	}
	byField := make(map[string]overrides.TOTPSnapshot, len(snaps))
	for _, snap := range snaps {
		byField[snap.Field] = snap
	}
	for i := range groups {
		applyFieldOTPs(groups[i].Fields, byField)
		applyFieldOTPs(groups[i].TOTP, byField)
		applyFieldOTPs(groups[i].Website, byField)
		for j := range groups[i].Modes {
			applyFieldOTPs(groups[i].Modes[j].Fields, byField)
		}
	}
}

func slicesHasConfiguredTOTP(fields []accountField) bool {
	for _, f := range fields {
		if isConfiguredTOTPField(f) {
			return true
		}
	}
	return false
}

func applyFieldOTPs(fields []accountField, byField map[string]overrides.TOTPSnapshot) {
	for i := range fields {
		if !isConfiguredTOTPField(fields[i]) {
			continue
		}
		snap, ok := byField[fields[i].Name]
		if !ok {
			continue
		}
		fields[i].OTPCode = snap.Formatted
		fields[i].OTPRemaining = snap.Remaining
		fields[i].OTPPlatform = fields[i].Group
	}
}

func isAccountPlatform(group string) bool {
	for _, name := range accountPlatforms {
		if name == group {
			return true
		}
	}
	return false
}

// connectionConfigured asks whether the saved inputs can enable the connection,
// not whether a previous credential ever passed a poll.
func connectionConfigured(group string, fields []accountField) bool {
	set := map[string]bool{}
	for _, f := range fields {
		set[f.Name] = f.Set
		if f.Kind == config.KindBool {
			set[f.Name] = f.On()
		}
	}
	switch group {
	case config.GroupHackerOne:
		return set["H1_USERNAME"] && set["H1_TOKEN"]
	case config.GroupIntigriti:
		return set["IT_TOKEN"]
	case config.GroupBugcrowd:
		return set["BC_SESSION"] || set["BC_PUBLIC_ONLY"] || (set["BC_EMAIL"] && set["BC_PASSWORD"])
	case config.GroupYesWeHack:
		return set["YWH_TOKEN"] || set["YWH_PUBLIC_ONLY"] || (set["YWH_EMAIL"] && set["YWH_PASSWORD"])
	case config.GroupVulBox:
		return set["VB_SESSION"] || set["VB_PUBLIC_ONLY"] || (set["VB_ACCOUNT"] && set["VB_PASSWORD"])
	case config.GroupIssueHunt:
		return set["IH_API_KEY"] || set["IH_PUBLIC_ONLY"]
	case config.GroupGObugfree:
		return set["GBF_TOKEN"] || set["GBF_PUBLIC_ONLY"] || (set["GBF_EMAIL"] && set["GBF_PASSWORD"])
	case config.GroupInspectiv:
		return set["INS_TOKEN"] || (set["INS_EMAIL"] && set["INS_PASSWORD"])
	case config.GroupCyberBay:
		return set["CB_TOKEN"] || (set["CB_EMAIL"] && set["CB_PASSWORD"])
	case config.GroupAI:
		return set["HUNTDECK_AI_BASE_URL"] && set["HUNTDECK_AI_MODEL"]
	case config.GroupPojia:
		return set["HUNTDECK_POJIA_KEY"]
	case config.GroupScan:
		return set["HUNTDECK_SCAN_KEY"]
	case config.GroupJev:
		return set["HUNTDECK_JEV_KEY"]
	case config.GroupHuntMail:
		return set["HUNTMAIL_URL"] && set["HUNTMAIL_API_KEY"]
	case config.GroupOnePassword:
		provider := ""
		for _, f := range fields {
			if f.Name == "HUNTDECK_1PASSWORD_PROVIDER" {
				provider = strings.TrimSpace(f.Value)
				if provider == "" {
					provider = f.Default
				}
			}
		}
		if provider == "connect" {
			return set["HUNTDECK_1PASSWORD_TOKEN"] && set["HUNTDECK_1PASSWORD_URL"]
		}
		return set["HUNTDECK_1PASSWORD_TOKEN"]
	case config.GroupAccess:
		return set["HUNTDECK_PASSWORD"]
	}
	for _, f := range fields {
		if f.Set {
			return true
		}
	}
	return false
}

func (g *accountGroup) connectionState(pending bool) {
	g.StateKey = "Not configured"
	for _, f := range g.Fields {
		if f.KeyUnavailable {
			g.State, g.StateKey, g.SignIn = "failed", "Configuration unavailable", nil
			return
		}
		if f.Unreadable {
			g.State, g.StateKey = "failed", "Needs attention"
			g.SignIn = nil
			return
		}
	}
	if pending {
		g.StateKey = "Waiting to apply"
		g.SignIn = nil // the runtime is still using the previous configuration
		return
	}
	if !g.Configured {
		if g.Key == config.GroupDisplay || g.Key == config.GroupBrowser || g.Key == config.GroupDeployment {
			g.StateKey = "Using defaults"
		}
		if g.Key == config.GroupAccess {
			g.StateKey = "Password not set"
		}
		return
	}
	g.StateKey = "Saved"
	if g.Key == config.GroupAccess {
		g.State, g.StateKey = "ok", "Password protection enabled"
	}
	if g.Platform {
		g.StateKey = "Waiting for verification"
	}
	for _, line := range g.SignIn {
		if line.State == "running" {
			g.State, g.StateKey = "running", "Signing in…"
			return
		}
	}
	for _, line := range g.SignIn {
		if line.State == "failed" {
			g.State, g.StateKey = "failed", "Needs attention"
			return
		}
	}
	for _, line := range g.SignIn {
		if g.Platform && line.RecentSync {
			g.StateKey = "Last sync OK"
		}
		if line.NameKey == "No login" && line.LabelKey == "public" {
			g.StateKey = "Public access"
			return
		}
		if line.State == "ok" {
			g.State, g.StateKey = "ok", "Connected"
			return
		}
	}
}

// validationDraft retains only non-secret submitted inputs. The cause is used
// solely to identify fields; configuration error text can include supplied
// values, so it never becomes page copy or a JSON response.
func validationDraft(r *http.Request, fields []overrides.FieldState, group string, cause error) *accountDraft {
	d := &accountDraft{Group: group, Values: map[string]string{}, Invalid: map[string]string{}, Retype: map[string]bool{}, Method: r.PostFormValue("connection_method")}
	detail := ""
	if cause != nil {
		detail = cause.Error()
	}
	for _, f := range fields {
		if f.Group != group {
			continue
		}
		if f.Secret() && r.PostFormValue(f.Name) != "" {
			d.Retype[f.Name] = true
		}
		if values, sent := r.PostForm[f.Name]; sent && !f.Secret() {
			value := ""
			if len(values) > 0 {
				value = strings.TrimSpace(values[0])
			}
			if f.Kind == config.KindBool {
				if isTrue(value) {
					value = "true"
				} else {
					value = "false"
				}
			}
			d.Values[f.Name] = value
		}
		if !strings.Contains(detail, f.Name) {
			continue
		}
		key := "Check this setting and try again."
		switch {
		case f.Name == "HUNTDECK_PASSWORD" && strings.Contains(detail, "op://"):
			key = "The access password must be stored locally and cannot use a 1Password reference."
		case strings.Contains(detail, "op://") || strings.Contains(detail, "requires 1Password") || strings.Contains(detail, "secret reference"):
			key = "Enter a valid 1Password op:// reference and configure 1Password first."
		case strings.HasSuffix(f.Name, "_TOTP_SECRET"):
			key = "Enter the authenticator setup key, not a six-digit code."
		case f.Name == "HUNTDECK_PASSWORD":
			key = "Use at least eight characters for the access password."
		case f.Kind == config.KindNumber:
			key = "Enter a number within the range shown below."
		case strings.Contains(detail, "together"):
			key = "Complete the related fields together."
		case strings.Contains(f.Name, "TIMEZONE"):
			key = "Choose a valid time zone."
		case strings.Contains(f.Name, "URL") || strings.HasSuffix(f.Name, "PROXY"):
			key = "Enter a valid service address."
		}
		d.Invalid[f.Name] = key
	}
	return d
}

func wantsAccountJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

type accountSaveResponse struct {
	Redirect string            `json:"redirect,omitempty"`
	Error    string            `json:"error,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
}

func (s *server) accountRedirect(w http.ResponseWriter, r *http.Request, group, msg string) {
	target := accountsURLWithReturn(group, msg, accountReturn(r))
	if wantsAccountJSON(r) {
		writeJSON(w, http.StatusOK, accountSaveResponse{Redirect: target})
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func accountGroupIcon(group string) string {
	switch group {
	case config.GroupAccess:
		return "shield"
	case config.GroupDisplay:
		return "palette"
	case config.GroupBrowser:
		return "browser"
	case config.GroupSources:
		return "rss"
	case config.GroupDeployment:
		return "server"
	case config.GroupHuntMail:
		return "inbox"
	case config.GroupOnePassword:
		return "key"
	case config.GroupNetwork:
		return "globe"
	case config.GroupPojia:
		return "bug"
	case config.GroupScan:
		return "radar"
	case config.GroupJev:
		return "cpu"
	case config.GroupAI:
		return "spark"
	default:
		return ""
	}
}

func accountGroupLabel(group string) string {
	switch group {
	case config.GroupOnePassword:
		return "1Password"
	case config.GroupNetwork:
		return "Network and login browser"
	case "security", "access":
		return "Access and security"
	case "application", "preferences", "display":
		return "Application preferences"
	case "browser":
		return "Login browser"
	case "sources":
		return "Custom sources"
	case "deployment":
		return "Application and diagnostics"
	default:
		return "Application settings"
	}
}

func fieldErrorCode(key string) string {
	switch key {
	case "Enter this value to connect.":
		return "required"
	case "Choose a connection method.":
		return "method"
	case "Enter the authenticator setup key, not a six-digit code.":
		return "totp"
	case "Use at least eight characters for the access password.":
		return "password"
	case "The access password must be stored locally and cannot use a 1Password reference.":
		return "op_password"
	case "Enter a valid 1Password op:// reference and configure 1Password first.":
		return "op_ref"
	case "The access passwords do not match.":
		return "password_match"
	case "Enter a number within the range shown below.":
		return "number"
	case "Complete the related fields together.":
		return "pair"
	case "Choose a valid time zone.":
		return "timezone"
	case "Enter a valid service address.":
		return "url"
	default:
		return "field"
	}
}

func (s *server) accountProblem(w http.ResponseWriter, r *http.Request, group string, draft *accountDraft, status int, code string) {
	if wantsAccountJSON(r) {
		fields := make(map[string]string, len(draft.Invalid))
		for name, key := range draft.Invalid {
			fields[name] = fieldErrorCode(key)
		}
		writeJSON(w, status, accountSaveResponse{Error: code, Fields: fields})
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), accountDraftKey{}, draft))
	message := "Check the highlighted settings. Nothing was changed."
	switch code {
	case "save":
		message = "The settings could not be saved. Try again in a moment."
	case "storage":
		message = "Saved configuration storage is unavailable. Restore the data backup before changing these settings."
	case "verification":
		message = "Settings are saved, but the connection check could not be scheduled. Reconnect to try again."
	}
	switch {
	case group == config.GroupAI:
		s.renderLLM(w, r, status, message)
	case settingsTabOf(group) == "email":
		s.renderMailSetup(w, r, status, mailSetupView{Name: setup.DefaultName}, message)
	default:
		s.renderSettings(w, r, status, message)
	}
}

// A syntactically valid replacement key can still fail every saved envelope.
// With no readable saved value, the editor cannot promise that a one-field
// replacement will repair the configuration; recovery must come first.
func configurationStorageUnavailable(fields []overrides.FieldState) bool {
	stored, unreadable := 0, 0
	for _, field := range fields {
		if field.KeyUnavailable {
			return true
		}
		if field.From == overrides.FromSaved {
			stored++
			if field.Unreadable {
				unreadable++
			}
		}
	}
	return stored > 0 && stored == unreadable
}
