package web

import (
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"testing"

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
		for _, want := range []string{"轮询周期", "轮询周期与同步说明"} {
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
		if !strings.Contains(body, " <b>gone quiet</b> ") {
			t.Error("settings?tab=reports lacks spaces around <b>gone quiet</b>")
		}
		if !strings.Contains(body, " <code>gone_quiet</code> ") {
			t.Error("settings?tab=reports lacks spaces around <code>gone_quiet</code>")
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
		if !strings.Contains(zhWebhook, "<title>添加 Webhook 渠道 · 通知 · HuntDeck</title>") {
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
