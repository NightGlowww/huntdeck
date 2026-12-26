package web

import (
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// A settings destination must stay reachable at its original URL. An inactive
// preference must never expose the controls of another form.
func TestSettingsDestinations(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	for _, tc := range []struct{ path, label, panel string }{
		{"/settings", "同步计划", "platforms"},
		{"/settings?tab=accounts", "账号连接", "acct-hackerone"},
		{"/settings?tab=application", "应用与安全", "acct-access"},
		{"/settings?tab=display", "外观与时区", "theme"},
		{"/settings?tab=reports", "报告偏好", "report-content"},
		{"/settings?tab=you", "项目评分", "huntscore"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			res, body := e.do(e.client(), http.MethodGet, tc.path, nil, http.Header{"Accept-Language": {"zh-CN"}})
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s returned %d", tc.path, res.StatusCode)
			}
			doc, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			nav := firstClassNode(doc, "settings-tabs")
			if nav == nil {
				t.Fatal("missing settings navigation")
			}
			active := findNodes(nav, func(n *html.Node) bool {
				return n.Data == "a" && attrVal(n, "aria-current") == "page"
			})
			if len(active) != 1 || attrVal(active[0], "href") != tc.path || strings.TrimSpace(htmlNodeText(active[0])) != tc.label {
				t.Errorf("expected a single active link to %s named %q", tc.path, tc.label)
			}
			if !strings.Contains(body, `id="`+tc.panel+`"`) {
				t.Errorf("missing %s", tc.panel)
			}
			if strings.Contains(body, `action="/settings/reports/clear-bodies"`) != (tc.panel == "report-content") {
				t.Error("local report deletion must be confined to report preferences")
			}
		})
	}
}
