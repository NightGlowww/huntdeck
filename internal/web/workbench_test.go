package web

import (
	"net/http"
	"strings"
	"testing"
)

func TestSystemAndIntegrationsWorkbenches(t *testing.T) {
	_, saved, _ := newAccountsEnv(t)
	e := newTestEnv(t, func(d *Deps) {
		d.Accounts = saved
		d.Browser = &fakeClipboardBrowser{tabs: []string{"fake"}}
	})
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/system", []string{"Notifications", "Preferences", "Access &amp; operations", "Appearance &amp; time zone", "Report preferences", "Program scoring", "Application &amp; security", "Logs"}},
		{"/integrations", []string{"Development interfaces", "Connected tools", "API", "MCP", "POJIA", "Scan handoff", "AI policy extraction"}},
	} {
		res, body := e.do(e.client(), http.MethodGet, tc.path, nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", tc.path, res.StatusCode)
		}
		// The sidebar is present on both pages. Inspect the directory
		// itself, so a menu shortcut cannot mask a missing or misplaced card.
		_, rest, found := strings.Cut(body, `<section class="workbench-grid"`)
		grid, _, end := strings.Cut(rest, "</section>")
		if !found || !end {
			t.Fatal("missing directory")
		}
		for _, moved := range []string{"/settings?tab=accounts", "/settings?tab=browser", "/1password", `href="/settings"`} {
			if strings.Contains(grid, moved) {
				t.Errorf("%s also owns %s", tc.path, moved)
			}
		}
		for _, want := range tc.want {
			if !strings.Contains(grid, want) {
				t.Errorf("%s: missing %q", tc.path, want)
			}
		}
		for _, link := range []string{`href="/system"`, `href="/integrations"`} {
			if !strings.Contains(body, link) {
				t.Errorf("%s: missing navigation link %q", tc.path, link)
			}
		}
	}
}
