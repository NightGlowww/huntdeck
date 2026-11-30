package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/config"
)

func TestApplicationSettingsHaveASeparateReachableTab(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	_, accounts := e.do(e.client(), http.MethodGet, "/settings?tab=accounts", nil, nil)
	for _, id := range []string{"acct-hackerone", "acct-gobugfree", "acct-network", "acct-scan", "acct-jev"} {
		if !strings.Contains(accounts, `id="`+id+`"`) {
			t.Errorf("established connection %s moved unexpectedly", id)
		}
	}
	for _, group := range []string{config.GroupAccess, config.GroupDisplay, config.GroupBrowser, config.GroupSources, config.GroupDeployment} {
		if strings.Contains(accounts, `id="acct-`+group+`"`) {
			t.Errorf("application group %s is still buried in accounts", group)
		}
	}
	if !strings.Contains(accounts, `href="/settings?tab=application"`) {
		t.Fatal("the application tab is not reachable")
	}
	res, application := e.do(e.client(), http.MethodGet, "/settings?tab=application", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("application page: %d", res.StatusCode)
	}
	doc, err := html.Parse(strings.NewReader(application))
	if err != nil {
		t.Fatal(err)
	}
	var groups []string
	walkHTML(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "section" && hasClass(n, "acct") {
			groups = append(groups, attrVal(n, "id"))
		}
	})
	if strings.Join(groups, ",") != "acct-access,acct-display,acct-browser,acct-sources,acct-deployment" {
		t.Fatalf("application groups/order: %v", groups)
	}
	if strings.Contains(application, `class="integration-status-strip account-status"`) {
		t.Fatal("connection statistics push the access controls down the application page")
	}
}

func TestApplicationSettingsSaveAndErrorReturnToTheirTab(t *testing.T) {
	for _, tc := range []struct{ group, field, value string }{
		{config.GroupAccess, "HUNTDECK_PASSWORD", "fixture access password"},
		{config.GroupDisplay, "HUNTDECK_LANGUAGE", "zh"},
		{config.GroupBrowser, "HUNTDECK_VNC", "false"},
		{config.GroupSources, "HUNTDECK_SOURCES", "examplefeed=https://feeds.example.com/programs.json"},
		{config.GroupDeployment, "HUNTDECK_LOG_LEVEL", "debug"},
	} {
		t.Run(tc.group, func(t *testing.T) {
			e, _, _ := newAccountsEnv(t)
			back := "/scan?program=fake%2Facme&target=*.acme.example"
			form := url.Values{"group": {tc.group}, tc.field: {tc.value}, "from": {back}}
			if tc.group == config.GroupAccess {
				form.Set("confirm_HUNTDECK_PASSWORD", tc.value)
			}
			res, _ := e.do(e.client(), http.MethodPost, "/settings/accounts", form, nil)
			location, err := url.Parse(res.Header.Get("Location"))
			if err != nil || res.StatusCode != http.StatusSeeOther || location.Path != "/settings" || location.Query().Get("tab") != "application" || location.Query().Get("from") != back || location.Fragment != "acct-"+tc.group {
				t.Fatalf("application save return: %d %s", res.StatusCode, res.Header.Get("Location"))
			}
		})
	}
	e, _, _ := newAccountsEnv(t)
	res, body := e.do(e.client(), http.MethodPost, "/settings/accounts", url.Values{"group": {config.GroupAccess}, "HUNTDECK_PASSWORD": {"fixture password"}, "confirm_HUNTDECK_PASSWORD": {"different"}, "from": {"/scan?program=fake%2Facme"}}, nil)
	if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, `id="config-access"`) || strings.Contains(body, `id="config-gobugfree"`) {
		t.Fatal("application form errors fell back to the accounts tab")
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	active := ""
	walkHTML(doc, func(n *html.Node) {
		if n.Data == "a" && hasClass(n, "on") && attrVal(n, "aria-current") == "page" {
			active = attrVal(n, "href")
		}
	})
	selected, err := url.Parse(active)
	if err != nil || selected.Query().Get("tab") != "application" || selected.Query().Get("from") != "/scan?program=fake%2Facme" {
		t.Fatal("error page selected the wrong settings tab or lost its workflow")
	}
}
