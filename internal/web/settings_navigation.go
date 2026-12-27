package web

import (
	"net/http"
	"net/url"
)

// settingsTab is a tab of the Settings page (?tab=).
type settingsTab struct {
	Key, Label, Icon string
	BackURL          string
	Preference       bool
	On               bool
}

// The preference pages share one primary destination. Their URLs, return
// paths, permissions and form handlers remain independent.
var settingsTabs = []settingsTab{
	{Key: "polling", Label: "Polling schedule", Icon: "refresh"},
	{Key: "accounts", Label: "Account connections", Icon: "key"},
	{Key: "browser", Label: "Login sessions", Icon: "browser"},
	{Key: "display", Label: "Appearance & time zone", Icon: "palette", Preference: true},
	{Key: "reports", Label: "Report preferences", Icon: "flag", Preference: true},
	{Key: "you", Label: "Program scoring", Icon: "gauge", Preference: true},
	{Key: "application", Label: "Application & security", Icon: "shield"},
}

// The overview must not send a user to a tab that would immediately
// fall back to the schedule. Public demos still offer the read-only tour.
func (s *server) visibleSettingsTabs() []settingsTab {
	out := make([]settingsTab, 0, len(settingsTabs))
	for _, tab := range settingsTabs {
		if s.ReadOnly {
			if tab.Key == "reports" {
				continue
			}
		} else if (tab.Key == "browser" && !s.hasBrowser()) ||
			((tab.Key == "accounts" || tab.Key == "application") && s.Accounts == nil) {
			continue
		}
		out = append(out, tab)
	}
	return out
}

// URL is the tab's address.
func (t settingsTab) URL() string {
	q := url.Values{}
	if t.Key != settingsTabs[0].Key {
		q.Set("tab", t.Key)
	}
	if back := safeAccountReturn(t.BackURL); back != "" {
		q.Set("from", back)
	}
	if len(q) == 0 {
		return "/settings"
	}
	return "/settings?" + q.Encode()
}

// openTab is the tab a request shows: the one its form is on, for a form
// shown again with an error, else ?tab=.
func openTab(r *http.Request) string {
	switch r.URL.Path {
	case "/settings/huntscore":
		return "you"
	case "/settings/reports", "/settings/reports/content", "/settings/reports/clear-bodies":
		return "reports"
	case "/settings/timezone":
		return "display"
	case "/settings/accounts", "/settings/accounts/reset":
		return settingsTabOf(r.PostFormValue("group"))
	case "/settings/restart":
		return "accounts"
	}
	keys := make([]string, len(settingsTabs))
	for i, t := range settingsTabs {
		keys[i] = t.Key
	}
	return oneOf(r.URL.Query().Get("tab"), keys...)
}

// A detail page keeps its way back in the toolbar. A collection uses
// that spot for the section switcher, with its own title by its actions.
func workspaceSection(page string) string {
	switch page {
	case "dashboard":
		return "Workspace"
	case "programs", "targets", "changes", "match":
		return "Program tracking"
	case "reports", "reportsanalytics", "reportsstanding", "email":
		return "My work"
	case "paid", "disclosed", "stats":
		return "Platform data"
	case "workbench", "methodology", "feedback":
		return "Administration"
	default:
		return ""
	}
}

// returnPath is shared by reload and language changes. A missing tab may
// have fallen back to the schedule. Preserve the resolved tab and safe
// account return only, including after a rendered form error.
func (pd pageData) returnPath(r *http.Request) string {
	if pd.Nav == "settings" {
		u := url.URL{Path: "/settings"}
		q := url.Values{}
		if pd.SettingsKey != "" && pd.SettingsKey != "polling" {
			q.Set("tab", pd.SettingsKey)
		} else if r.URL.Query().Get("runs") == "more" {
			q.Set("runs", "more")
		}
		if back := accountReturnFromContext(r.Context()); back != "" {
			q.Set("from", back)
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	u := url.URL{Path: r.URL.Path}
	if r.Method == http.MethodGet && r.URL.RawQuery != "" {
		q := r.URL.Query()
		q.Del("msg")
		q.Del("err")
		// A disabled optional tab falls back to Overview. Never put
		// the unavailable URL back in the reload link or language form.
		if program, ok := pd.Data.(programData); ok {
			if program.Tab == "overview" {
				q.Del("tab")
			} else {
				q.Set("tab", program.Tab)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}
