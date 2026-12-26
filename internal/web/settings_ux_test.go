package web

import (
	"context"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/platform"
	"golang.org/x/net/html"
)

func TestSettingsUX(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()

	t.Run("interval hints and grouped platform layout", func(t *testing.T) {
		res, body := e.do(c, http.MethodGet, "/settings", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /settings: %d", res.StatusCode)
		}
		if strings.Contains(body, `<table class="schedule`) {
			t.Error("GET /settings still renders legacy table.schedule")
		}
		for _, want := range []string{
			`class="sched-head"`,
			`class="sched-list"`,
			`class="sched-row`,
			`class="sched-extras"`,
			`class="sched-help panel-foot"`,
			`class="toggle"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET /settings missing %s", want)
			}
		}
		doc, err := html.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse /settings HTML: %v", err)
		}

		var hints []*html.Node
		var inputs []*html.Node
		walkHTML(doc, func(n *html.Node) {
			if n.Type != html.ElementNode {
				return
			}
			if hasClass(n, "ival-hint") {
				hints = append(hints, n)
			}
			if n.Data == "input" && hasClass(n, "interval") {
				inputs = append(inputs, n)
			}
		})

		if len(inputs) < 3 {
			t.Fatalf("found %d input.interval elements, want at least 3 (quick, full, web_interval)", len(inputs))
		}
		if len(hints) == 0 {
			t.Fatal("found 0 .ival-hint elements")
		}
		for _, h := range hints {
			if h.Parent == nil || !hasClass(h.Parent, "ival-box") || !hasAncestorClass(h, "sched-row") {
				t.Errorf(".ival-hint not nested cleanly inside .sched-row .ival-box (parent=%q)", nodeTag(h.Parent))
			}
		}
		for _, in := range inputs {
			parent := in.Parent
			if parent == nil {
				t.Errorf("input.interval %q has nil parent", attrVal(in, "name"))
				continue
			}
			if !hasClass(parent, "ival-box") || parent.Data != "div" {
				t.Errorf("input.interval %q parent is <%s class=%q>, want <div class=\"ival-box\">", attrVal(in, "name"), parent.Data, attrVal(parent, "class"))
			}
			var siblingHints int
			walkHTML(parent, func(n *html.Node) {
				if n.Type == html.ElementNode && hasClass(n, "ival-hint") {
					siblingHints++
				}
			})
			if siblingHints != 1 {
				t.Errorf("input.interval %q parent has %d .ival-hint elements, want 1", attrVal(in, "name"), siblingHints)
			}
		}

		formsCSS, err := fs.ReadFile(staticFS, "static/css/09-forms.css")
		if err != nil {
			t.Fatal(err)
		}
		var hasPillToggle bool
		for _, r := range parseCSS(string(formsCSS), "09-forms.css") {
			if r.sel == `label.toggle input[type="checkbox"]` && r.props["border-radius"] == "999px" {
				hasPillToggle = true
			}
		}
		if !hasPillToggle {
			t.Error("09-forms.css missing pill toggle switch rule for label.toggle input[type=\"checkbox\"]")
		}

		acctCSS, err := fs.ReadFile(staticFS, "static/css/25-accounts.css")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range parseCSS(string(acctCSS), "25-accounts.css") {
			if r.sel == "#platforms .pollc > span" && r.props["display"] == "none" {
				t.Error("25-accounts.css still hides #platforms .pollc > span below 1700px")
			}
		}

		_, zhBody := e.do(c, http.MethodGet, "/settings", nil, http.Header{"Accept-Language": {"zh-CN,zh;q=0.9"}})
		for _, want := range []string{"快速同步间隔", "全量同步间隔", "同步间隔与规则"} {
			if !strings.Contains(zhBody, want) {
				t.Errorf("Chinese /settings missing %q", want)
			}
		}
	})

	t.Run("reports tab spacing around gone quiet", func(t *testing.T) {
		res, body := e.do(c, http.MethodGet, "/settings?tab=reports", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /settings?tab=reports: %d", res.StatusCode)
		}
		if !strings.Contains(body, `data-info-tip`) || !strings.Contains(body, `gone_quiet`) {
			t.Error("settings?tab=reports missing on-demand info-tip documenting gone_quiet")
		}
		if !strings.Contains(body, `Save threshold`) || !strings.Contains(body, `Save sync settings`) {
			t.Error("settings?tab=reports missing action+object button labels")
		}
	})

	t.Run("single h1 on settings and notifications", func(t *testing.T) {
		for _, path := range []string{"/settings", "/settings/notifications"} {
			res, body := e.do(c, http.MethodGet, path, nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: %d", path, res.StatusCode)
			}
			if got := strings.Count(body, "<h1"); got != 1 {
				t.Errorf("%s rendered %d <h1 elements, want 1", path, got)
			}
			if !strings.Contains(body, `<nav class="trail"`) {
				t.Errorf("%s lacks topbar .trail navigation", path)
			}
		}
	})

	t.Run("system css deduplication and template localization hooks", func(t *testing.T) {
		sysCSS, err := fs.ReadFile(staticFS, "static/css/21-system.css")
		if err != nil {
			t.Fatal(err)
		}
		var evgLegendCount, evGridCount int
		for _, r := range parseCSS(string(sysCSS), "21-system.css") {
			if r.sel == ".evg legend" {
				evgLegendCount++
			}
			if r.sel == ".evgroups .events-grid" {
				evGridCount++
			}
		}
		if evgLegendCount != 1 || evGridCount != 1 {
			t.Errorf("21-system.css duplicate event-grid rules: legend=%d grid=%d, want 1 each", evgLegendCount, evGridCount)
		}

		logsCSS, err := fs.ReadFile(staticFS, "static/css/28-logs.css")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range parseCSS(string(logsCSS), "28-logs.css") {
			if fsVal := r.props["font-size"]; fsVal != "" && !strings.Contains(fsVal, "var(--fs") {
				t.Errorf("28-logs.css %q font-size %q does not scale with --fs", r.sel, fsVal)
			}
		}

		seedTmpl, err := fs.ReadFile(templateFS, "templates/partials/demo-seed.html")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(seedTmpl), `{{T "Last exported"}}`) {
			t.Error("demo-seed.html missing {{T \"Last exported\"}}")
		}
	})

	t.Run("system design system and controls polish", func(t *testing.T) {
		formsCSS, err := fs.ReadFile(staticFS, "static/css/09-forms.css")
		if err != nil {
			t.Fatal(err)
		}
		var hasDangerBg, hasGhostCalm, hasDialogContrast, hasLinkSmall bool
		for _, r := range parseCSS(string(formsCSS), "09-forms.css") {
			if r.sel == "button.danger" && r.props["background"] != "" {
				hasDangerBg = true
			}
			if r.sel == "button.ghost.danger" && r.props["border-color"] == "transparent" && r.props["background"] == "transparent" {
				hasGhostCalm = true
			}
			if r.sel == ".vdialog .danger" && strings.Contains(r.props["background"], "light-dark(") {
				hasDialogContrast = true
			}
			if r.sel == "button.link.small" && r.props["height"] == "auto" && r.props["padding"] == "2px 0" {
				hasLinkSmall = true
			}
		}
		if !hasDangerBg || !hasGhostCalm || !hasDialogContrast || !hasLinkSmall {
			t.Errorf("09-forms.css button polish incomplete: dangerBg=%v ghostCalm=%v dialogContrast=%v linkSmall=%v",
				hasDangerBg, hasGhostCalm, hasDialogContrast, hasLinkSmall)
		}

		chipsCSS, err := fs.ReadFile(staticFS, "static/css/06-chips.css")
		if err != nil {
			t.Fatal(err)
		}
		var hasUnmet bool
		for _, r := range parseCSS(string(chipsCSS), "06-chips.css") {
			if strings.Contains(r.sel, ".chip.unmet") && r.props["color"] == "var(--bad)" {
				hasUnmet = true
			}
		}
		if !hasUnmet {
			t.Error("06-chips.css missing .chip.unmet styling")
		}

		_, logsBody := e.do(c, http.MethodGet, "/logs", nil, nil)
		for _, want := range []string{`toggle toggle-sm logs-auto`, `data-empty-text=`, `data-logs-clear disabled data-confirm=`, `data-logs-export aria-disabled="true"`} {
			if !strings.Contains(logsBody, want) {
				t.Errorf("empty /logs missing %s", want)
			}
		}

		_, zhWebhook := e.do(c, http.MethodGet, "/settings/notifications/new?kind=webhook", nil, http.Header{"Accept-Language": {"zh-CN,zh;q=0.9"}})
		if !strings.Contains(zhWebhook, "<title>添加 Webhook 渠道 · 消息通知 · HuntDeck</title>") {
			t.Errorf("zh webhook form title not localized cleanly")
		}

		notifTmpl, err := fs.ReadFile(templateFS, "templates/notification.html")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(notifTmpl), `form="delete-channel"`) || !strings.Contains(string(notifTmpl), `data-confirm=`) {
			t.Error("notification.html delete button missing data-confirm")
		}
		notifsTmpl, err := fs.ReadFile(templateFS, "templates/notifications.html")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(notifsTmpl), `class="table-wrap deliveries-scroll"`) || !strings.Contains(string(notifsTmpl), `<table class="cards">`) {
			t.Error("notifications.html deliveries table missing deliveries-scroll or cards class")
		}
		settingsTmpl, err := fs.ReadFile(templateFS, "templates/settings.html")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(settingsTmpl), `data-browser-close{{if not .Running}} disabled{{end}}`) {
			t.Error("settings.html Close browser button missing disabled guard when stopped")
		}
	})

	t.Run("signin link deduplication across polling and browser states", func(t *testing.T) {
		now := time.Now().Add(-2 * time.Minute)
		e := newTestEnv(t, func(d *Deps) {
			d.Browser = &fakeClipboardBrowser{tabs: []string{"bugcrowd", "intigriti", "hackerone"}}
			d.VNC = &VNC{Addr: "127.0.0.1:1", Dir: t.TempDir()}
			d.SignIn = func(context.Context, string) error { return nil }
			d.WebSyncs = nil
			d.Platforms = []PlatformInfo{
				{
					Name: "bugcrowd",
					Credentials: func() []platform.Credential {
						return []platform.Credential{{Name: "Website login", LastOK: &now}}
					},
				},
				{
					Name: "intigriti",
					Credentials: func() []platform.Credential {
						return []platform.Credential{{
							Name:     "Website login",
							LastFail: &now,
							Failure:  `intigriti: website login: the page didn't move on from login`,
						}}
					},
				},
				{
					Name: "hackerone",
					Credentials: func() []platform.Credential {
						return []platform.Credential{{
							Name:     "Website login",
							LastFail: &now,
							Failure:  `hackerone: website login: the account asks for a 2FA code`,
						}}
					},
				},
			}
		})
		c := e.client()

		res, body := e.do(c, http.MethodGet, "/settings", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /settings: %d", res.StatusCode)
		}
		doc, err := html.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse /settings HTML: %v", err)
		}

		rowFor := func(containerCls, pfCls string) *html.Node {
			for _, row := range findClassNodes(doc, containerCls) {
				if len(findClassNodes(row, pfCls)) > 0 {
					return row
				}
			}
			t.Fatalf("missing %s for %s", containerCls, pfCls)
			return nil
		}

		// 1) Healthy Website login: "Open login browser" once in .signin-acts alongside "Sign in now".
		bcEntry := firstClassNode(rowFor("sched-row", "pf-bugcrowd"), "signin-entry")
		if bcEntry == nil {
			t.Fatal("bugcrowd missing .signin-entry")
		}
		bcActs := firstClassNode(bcEntry, "signin-acts")
		if bcActs == nil {
			t.Fatal("bugcrowd missing .signin-acts")
		}
		if got := strings.Count(htmlNodeText(bcActs), "Open login browser"); got != 1 {
			t.Errorf("healthy Website login .signin-acts has %d 'Open login browser', want 1", got)
		}
		if len(findNodes(bcActs, func(n *html.Node) bool { return n.Data == "form" && hasAttr(n, "data-browser-signin") })) != 1 {
			t.Errorf("healthy Website login .signin-acts missing Sign in now form")
		}
		if !strings.Contains(htmlNodeText(bcActs), "Sign in now") {
			t.Errorf("healthy Website login .signin-acts missing 'Sign in now'")
		}
		if firstClassNode(bcEntry, "signin-why") != nil {
			t.Errorf("healthy Website login unexpectedly rendered .signin-why")
		}

		// 2) Failed Website login ("didn't move on"): ActionURL == Watch == "/settings?tab=browser".
		// "Open login browser" appears ONLY ONCE inside .signin-entry (in .signin-why, NOT .signin-acts).
		itEntry := firstClassNode(rowFor("sched-row", "pf-intigriti"), "signin-entry")
		if itEntry == nil {
			t.Fatal("intigriti missing .signin-entry")
		}
		if got := strings.Count(htmlNodeText(itEntry), "Open login browser"); got != 1 {
			t.Errorf("stalled Website login .signin-entry has %d 'Open login browser', want 1", got)
		}
		itActs := firstClassNode(itEntry, "signin-acts")
		if itActs == nil {
			t.Fatal("intigriti missing .signin-acts")
		}
		if strings.Contains(htmlNodeText(itActs), "Open login browser") {
			t.Errorf("stalled Website login duplicated 'Open login browser' inside .signin-acts")
		}
		if !strings.Contains(htmlNodeText(itActs), "Sign in now") {
			t.Errorf("stalled Website login missing 'Sign in now' inside .signin-acts")
		}
		itWhy := firstClassNode(itEntry, "signin-why")
		if itWhy == nil {
			t.Fatal("intigriti missing .signin-why")
		}
		itWhyLink := firstTagNode(itWhy, "a")
		if itWhyLink == nil || attrVal(itWhyLink, "href") != "/settings?tab=browser" || !strings.Contains(htmlNodeText(itWhyLink), "Open login browser") {
			t.Errorf("intigriti .signin-why link mismatch: node=%v href=%q text=%q", itWhyLink != nil, attrVal(itWhyLink, "href"), htmlNodeText(itWhyLink))
		}

		// 3) Failed 2FA login ("2fa"): ActionURL ends with #acct-H1_TOTP_SECRET != Watch.
		h1Entry := firstClassNode(rowFor("sched-row", "pf-hackerone"), "signin-entry")
		if h1Entry == nil {
			t.Fatal("hackerone missing .signin-entry")
		}
		h1Why := firstClassNode(h1Entry, "signin-why")
		if h1Why == nil {
			t.Fatal("hackerone missing .signin-why")
		}
		h1WhyLink := firstTagNode(h1Why, "a")
		if h1WhyLink == nil || !strings.HasSuffix(attrVal(h1WhyLink, "href"), "#acct-H1_TOTP_SECRET") {
			t.Errorf("hackerone 2FA .signin-why link = %q, want suffix #acct-H1_TOTP_SECRET", attrVal(h1WhyLink, "href"))
		}
		h1Acts := firstClassNode(h1Entry, "signin-acts")
		if h1Acts == nil || strings.Count(htmlNodeText(h1Acts), "Open login browser") != 1 || !strings.Contains(htmlNodeText(h1Acts), "Sign in now") {
			t.Errorf("hackerone 2FA .signin-acts missing 'Open login browser' or 'Sign in now'")
		}

		// Verify Browser tab state keeps .signin-why action links intact and omits .signin-acts inside .bwr-platform-status.
		res, bwrBody := e.do(c, http.MethodGet, "/settings?tab=browser", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /settings?tab=browser: %d", res.StatusCode)
		}
		bwrDoc, err := html.Parse(strings.NewReader(bwrBody))
		if err != nil {
			t.Fatalf("parse /settings?tab=browser HTML: %v", err)
		}
		bwrRowFor := func(pfCls string) *html.Node {
			for _, row := range findClassNodes(bwrDoc, "bwr-platform-row") {
				if len(findClassNodes(row, pfCls)) > 0 {
					return row
				}
			}
			t.Fatalf("missing .bwr-platform-row for %s", pfCls)
			return nil
		}
		if st := firstClassNode(bwrRowFor("pf-intigriti"), "bwr-platform-status"); st == nil || firstClassNode(st, "signin-acts") != nil {
			t.Errorf("browser tab intigriti status unexpectedly rendered .signin-acts")
		} else if a := firstTagNode(firstClassNode(st, "signin-why"), "a"); a == nil || attrVal(a, "href") != "/settings?tab=browser" {
			t.Errorf("browser tab intigriti .signin-why a href = %q, want /settings?tab=browser", attrVal(a, "href"))
		}
		if st := firstClassNode(bwrRowFor("pf-hackerone"), "bwr-platform-status"); st == nil || firstClassNode(st, "signin-acts") != nil {
			t.Errorf("browser tab hackerone status unexpectedly rendered .signin-acts")
		} else if a := firstTagNode(firstClassNode(st, "signin-why"), "a"); a == nil || !strings.HasSuffix(attrVal(a, "href"), "#acct-H1_TOTP_SECRET") {
			t.Errorf("browser tab hackerone .signin-why a href = %q, want suffix #acct-H1_TOTP_SECRET", attrVal(a, "href"))
		}
	})

	t.Run("browser tab authenticator tiles and css specificity", func(t *testing.T) {
		src := config.Source{
			LookupEnv: func(string) (string, bool) { return "", false },
			ReadFile:  func(string) ([]byte, error) { return nil, os.ErrNotExist },
		}
		cb := &fakeClipboardBrowser{tabs: []string{"hackerone", "fake"}}
		e, saved, _ := newConfigurationEnv(t, src, func(d *Deps) {
			d.Browser = cb
			d.VNC = &VNC{Addr: "127.0.0.1:1", Dir: t.TempDir()}
		})
		const secret = "JBSWY3DPEHPK3PXP"
		if err := saved.Save(context.Background(), map[string]*string{"H1_TOTP_SECRET": strPtr(secret)}); err != nil {
			t.Fatal(err)
		}

		res, body := e.do(e.client(), http.MethodGet, "/settings?tab=browser", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET /settings?tab=browser: %d", res.StatusCode)
		}
		doc, err := html.Parse(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parse /settings?tab=browser HTML: %v", err)
		}
		bwr := firstClassNode(doc, "bwr")
		if bwr == nil {
			t.Fatal("missing #browser.bwr container")
		}
		if firstClassNode(bwr, "bwr-controls") == nil {
			t.Error("browser tab missing .bwr-controls")
		}
		otpList := firstClassNode(bwr, "bwr-otp-list")
		if otpList == nil {
			t.Fatal("browser tab missing .bwr-otp-list")
		}
		tile := firstClassNode(otpList, "otp-live-inline")
		if tile == nil {
			t.Fatal("browser tab missing .bwr-otp-list .otp-live-inline")
		}
		for _, part := range []string{"otp-card-head", "otp-card-code", "otp-acts"} {
			if firstClassNode(tile, part) == nil {
				t.Errorf(".otp-live-inline missing .%s", part)
			}
		}
		if firstClassNode(bwr, "bwr-platforms-sec") == nil {
			t.Error("browser tab missing .bwr-platforms-sec")
		}

		browserCSS, err := fs.ReadFile(staticFS, "static/css/24-browser.css")
		if err != nil {
			t.Fatal(err)
		}
		var hasTileGrid bool
		for _, r := range parseCSS(string(browserCSS), "24-browser.css") {
			if r.sel == ".bwr .bwr-otp-list .otp-live-inline" && r.media == "" && r.props["display"] == "grid" {
				hasTileGrid = true
			}
		}
		if !hasTileGrid {
			t.Error("24-browser.css missing unconditional .bwr .bwr-otp-list .otp-live-inline { display: grid }")
		}

		sysCSS, err := fs.ReadFile(staticFS, "static/css/21-system.css")
		if err != nil {
			t.Fatal(err)
		}
		acctCSS, err := fs.ReadFile(staticFS, "static/css/25-accounts.css")
		if err != nil {
			t.Fatal(err)
		}
		sysRules := parseCSS(string(sysCSS), "21-system.css")
		acctRules := parseCSS(string(acctCSS), "25-accounts.css")
		for _, sr := range sysRules {
			if sr.media == "" {
				continue
			}
			for _, ar := range acctRules {
				if ar.media != "" || ar.sel != sr.sel {
					continue
				}
				for prop, want := range sr.props {
					if got, ok := ar.props[prop]; ok && got != want {
						t.Errorf("21-system.css responsive rule %q (%s: %s inside %q) overridden unconditionally by 25-accounts.css (%s: %s)",
							sr.sel, prop, want, sr.media, prop, got)
					}
				}
			}
		}
	})
}

func walkHTML(n *html.Node, fn func(*html.Node)) {
	fn(n)
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walkHTML(c, fn)
	}
}

func hasAncestorClass(n *html.Node, cls string) bool {
	for p := n.Parent; p != nil; p = p.Parent {
		if p.Type == html.ElementNode && hasClass(p, cls) {
			return true
		}
	}
	return false
}

func attrVal(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func hasClass(n *html.Node, cls string) bool {
	return slices.Contains(strings.Fields(attrVal(n, "class")), cls)
}

func nodeTag(n *html.Node) string {
	if n == nil {
		return ""
	}
	return n.Data
}

func hasAttr(n *html.Node, key string) bool {
	if n == nil {
		return false
	}
	for _, a := range n.Attr {
		if a.Key == key {
			return true
		}
	}
	return false
}

func findNodes(root *html.Node, pred func(*html.Node) bool) []*html.Node {
	if root == nil {
		return nil
	}
	var out []*html.Node
	walkHTML(root, func(n *html.Node) {
		if n.Type == html.ElementNode && pred(n) {
			out = append(out, n)
		}
	})
	return out
}

func findClassNodes(root *html.Node, cls string) []*html.Node {
	return findNodes(root, func(n *html.Node) bool { return hasClass(n, cls) })
}

func firstClassNode(root *html.Node, cls string) *html.Node {
	nodes := findClassNodes(root, cls)
	if len(nodes) == 0 {
		return nil
	}
	return nodes[0]
}

func firstTagNode(root *html.Node, tag string) *html.Node {
	nodes := findNodes(root, func(n *html.Node) bool { return n.Data == tag })
	if len(nodes) == 0 {
		return nil
	}
	return nodes[0]
}

func htmlNodeText(root *html.Node) string {
	if root == nil {
		return ""
	}
	var b strings.Builder
	walkHTML(root, func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
	})
	return b.String()
}
