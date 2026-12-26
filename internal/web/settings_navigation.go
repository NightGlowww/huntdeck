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
