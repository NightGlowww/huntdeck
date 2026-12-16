package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/overrides"
)

type accountMode struct {
	Key, Label string
	Selected   bool
	Fields     []accountField
}

func connectionModes(group string) []accountMode {
	api := accountMode{Key: "api", Label: "API token"}
	login := accountMode{Key: "login", Label: "Email and password"}
	session := accountMode{Key: "session", Label: "Existing session"}
	public := accountMode{Key: "public", Label: "Public programs only"}
	switch group {
	case config.GroupHackerOne, config.GroupIntigriti:
		return []accountMode{api}
	case config.GroupBugcrowd:
		return []accountMode{login, session, public}
	case config.GroupIssueHunt:
		return []accountMode{api, public}
	case config.GroupYesWeHack, config.GroupGObugfree:
		return []accountMode{login, api, public}
	case config.GroupVulBox:
		login.Label = "Account and password"
		return []accountMode{login, session, public}
	case config.GroupInspectiv, config.GroupCyberBay:
		return []accountMode{login, api}
	}
	return nil
}

func authenticationField(f config.Field) bool {
	return acctSection(f.Name) != "advanced"
}

func fieldConnectionMode(f config.Field) string {
	if strings.HasSuffix(f.Name, "_PUBLIC_ONLY") {
		return "public"
	}
	if strings.HasSuffix(f.Name, "_SESSION") {
		return "session"
	}
	if acctSection(f.Name) == "api" {
		return "api"
	}
	if acctSection(f.Name) == "web" {
		return "login"
	}
	return ""
}

func optionalWebsite(group string) bool {
	return group == config.GroupHackerOne || group == config.GroupIntigriti
}

func (g *accountGroup) prepareMethods(draft *accountDraft) {
	g.Modes = connectionModes(g.Key)
	if len(g.Modes) == 0 {
		return
	}
	states := make([]overrides.FieldState, 0, len(g.Fields))
	for _, field := range g.Fields {
		states = append(states, field.FieldState)
	}
	selected := savedConnectionMethod(g.Key, states)
	g.SavedMethod = selected
	if draft != nil && draft.Group == g.Key && draft.Method != "" {
		selected = draft.Method
	}
	for _, f := range g.Fields {
		mode := fieldConnectionMode(f.Field)
		if mode == "public" {
			continue // the connection-method selector owns this switch
		}
		if mode == "" {
			g.Advanced = append(g.Advanced, f)
			g.AdvancedOpen = g.AdvancedOpen || f.ErrorKey != ""
			continue
		}
		if !optionalWebsite(g.Key) && strings.HasSuffix(f.Name, "_TOTP_SECRET") {
			g.TOTP = append(g.TOTP, f)
			continue
		}
		if mode == "login" && optionalWebsite(g.Key) {
			g.Website = append(g.Website, f)
			g.WebsiteSet = g.WebsiteSet || f.Set || f.Unreadable || f.ErrorKey != ""
			continue
		}
		for i := range g.Modes {
			if g.Modes[i].Key == mode {
				g.Modes[i].Fields = append(g.Modes[i].Fields, f)
			}
		}
	}
	for i := range g.Modes {
		g.Modes[i].Selected = g.Modes[i].Key == selected
	}
}

// The mode is a user choice, separate from the internal field identifiers.
// Scripts that omit it retain the existing partial-update contract.
func applyConnectionMethod(r *http.Request, fields []overrides.FieldState, group string, changes map[string]*string) {
	method := r.PostFormValue("connection_method")
	if method == "" || !isAccountPlatform(group) {
		return
	}
	if before, supplied := r.PostForm["connection_method_before"]; supplied && len(before) > 0 {
		if method == before[0] {
			return
		}
	} else if method == savedConnectionMethod(group, fields) {
		return
	}
	for _, f := range fields {
		if f.Group != group {
			continue
		}
		mode := fieldConnectionMode(f.Field)
		if mode == "public" {
			value := "false"
			if method == "public" {
				value = "true"
			}
			if f.On() != (method == "public") {
				changes[f.Name] = &value
			}
			continue
		}
		if mode == "" || mode == method || (mode == "login" && optionalWebsite(group) && method == "api") || (!optionalWebsite(group) && method != "public" && strings.HasSuffix(f.Name, "_TOTP_SECRET")) {
			continue
		}
		if f.Set || f.Unreadable {
			changes[f.Name] = new(string)
		}
	}
}

func connectionMethodProblem(r *http.Request, fields []overrides.FieldState, group string) *accountDraft {
	method := r.PostFormValue("connection_method")
	if method == "" || !isAccountPlatform(group) {
		return nil
	}
	if !slices.ContainsFunc(connectionModes(group), func(m accountMode) bool { return m.Key == method }) {
		draft := validationDraft(r, fields, group, nil)
		draft.Invalid["connection_method"] = "Choose a connection method."
		return draft
	}
	if method == "public" {
		return nil
	}
	draft := validationDraft(r, fields, group, nil)
	for _, f := range fields {
		if f.Group != group || fieldConnectionMode(f.Field) != method || strings.HasSuffix(f.Name, "_TOTP_SECRET") {
			continue
		}
		set := f.Set && !f.Unreadable
		if _, submitted := r.PostForm[f.Name]; submitted {
			value := r.PostFormValue(f.Name)
			if !strings.HasSuffix(f.Name, "PASSWORD") {
				value = strings.TrimSpace(value)
			}
			if !f.Secret() || value != "" {
				set = value != ""
			}
		}
		if r.PostFormValue("clear_"+f.Name) != "" {
			set = false
		}
		if !set {
			draft.Invalid[f.Name] = "Enter this value to connect."
		}
	}
	if len(draft.Invalid) > 0 {
		return draft
	}
	return nil
}

// Disconnect removes the authentication bundle together so an email without a
// password cannot trap the user in a configuration that never validates.
func disconnectChanges(fields []overrides.FieldState, group string, websiteOnly bool) map[string]*string {
	changes := map[string]*string{}
	for _, f := range fields {
		if f.Group != group {
			continue
		}
		mode := fieldConnectionMode(f.Field)
		if websiteOnly {
			if optionalWebsite(group) && mode == "login" {
				changes[f.Name] = new(string)
			}
		} else if isAccountPlatform(group) {
			if mode == "public" {
				value := "false"
				changes[f.Name] = &value
			} else if authenticationField(f.Field) {
				changes[f.Name] = new(string)
			}
		} else if group == config.GroupAI {
			changes[f.Name] = new(string)
		} else if (group == config.GroupHuntMail && (f.Name == "HUNTMAIL_URL" || f.Name == "HUNTMAIL_API_KEY")) ||
			(group == config.GroupScan && f.Name == "HUNTDECK_SCAN_KEY") ||
			(group == config.GroupPojia && f.Name == "HUNTDECK_POJIA_KEY") ||
			(group == config.GroupJev && f.Name == "HUNTDECK_JEV_KEY") {
			changes[f.Name] = new(string)
		}
	}
	return changes
}

func savedConnectionMethod(group string, fields []overrides.FieldState) string {
	modes := connectionModes(group)
	if len(modes) == 0 {
		return ""
	}
	selected := modes[0].Key
	for _, mode := range []string{"login", "session", "api", "public"} {
		if !slices.ContainsFunc(modes, func(m accountMode) bool { return m.Key == mode }) {
			continue
		}
		for _, field := range fields {
			if field.Group == group && fieldConnectionMode(field.Field) == mode && ((mode == "public" && field.On()) || (mode != "public" && field.Set)) {
				selected = mode
			}
		}
	}
	return selected
}
