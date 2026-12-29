package web

import (
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// Read the actual sidebar, excluding the mobile dock and jump menu, which
// may legitimately contain links to the same page.
func mainNavLinks(t *testing.T, body string) []*html.Node {
	t.Helper()
	doc := parseContractHTML(t, body)
	nav := findNodes(doc, func(n *html.Node) bool { return n.Data == "nav" && attrVal(n, "id") == "main-nav" })
	if len(nav) != 1 {
		t.Fatalf("expected one main navigation region, got %d", len(nav))
	}
	return contractElements(nav[0], "a", "")
}

func requireSidebarLocation(t *testing.T, body, current string, others ...string) {
	t.Helper()
	links := map[string]int{}
	var active []string
	for _, a := range mainNavLinks(t, body) {
		href := attrVal(a, "href")
		links[href]++
		if attrVal(a, "aria-current") == "page" {
			active = append(active, href)
		}
	}
	if len(active) != 1 || active[0] != current {
		t.Errorf("current links %v, want only %s", active, current)
	}
	for _, href := range append([]string{current}, others...) {
		if links[href] != 1 {
			t.Errorf("found %d links to %s in sidebar, want 1", links[href], href)
		}
	}
}

func TestNavGroupStylesAndMarkup(t *testing.T) {
	shellCSS, err := fs.ReadFile(staticFS, "static/css/02-shell.css")
	if err != nil {
		t.Fatal(err)
	}
	shellRules := parseCSS(string(shellCSS), "02-shell.css")

	var hasNavGroupLinkStyle, hasNavGroupHeadStyle, hasToggleHoverTransparent bool
	for _, r := range shellRules {
		if r.sel == ".nav .group" {
			if fsVal, ok := r.props["font-size"]; ok && !strings.Contains(fsVal, "var(--fs,") {
				t.Errorf("02-shell.css: .nav .group hardcodes font-size: %q without var(--fs,", fsVal)
			}
		}
		if r.sel == ".nav a.nav-group-link" && r.media == "" {
			if strings.Contains(r.props["font-size"], "var(--fs,") {
				hasNavGroupLinkStyle = true
			}
		}
		if r.sel == ".nav-group-head" && r.media == "" {
			if r.props["display"] == "flex" {
				hasNavGroupHeadStyle = true
			}
		}
		if strings.Contains(r.sel, "button.nav-group-toggle:hover") && r.media == "" {
			if r.props["background"] == "transparent" {
				hasToggleHoverTransparent = true
			}
		}
	}
	if !hasNavGroupLinkStyle {
		t.Error("02-shell.css: missing .nav a.nav-group-link section heading style")
	}
	if !hasNavGroupHeadStyle {
		t.Error("02-shell.css: missing .nav-group-head flex row style")
	}
	if !hasToggleHoverTransparent {
		t.Error("02-shell.css: button.nav-group-toggle:hover must set background: transparent to override button:hover in 09-forms.css")
	}

	respCSS, err := fs.ReadFile(staticFS, "static/css/10-responsive.css")
	if err != nil {
		t.Fatal(err)
	}
	respRules := parseCSS(string(respCSS), "10-responsive.css")

	var (
		hasCollapsed1100, hasCollapsed1100Label, hasCollapsed1100Toggle         bool
		hasCollapsedMin, hasCollapsedMinLabel, hasCollapsedMinToggle            bool
		hasMobileHidden, hasMobileOpen, hasMobileOpenLabel, hasMobileOpenToggle bool
	)
	for _, r := range respRules {
		switch {
		case strings.Contains(r.media, "max-width: 1100px") && r.sel == ".nav a.nav-group-link":
			if r.props["width"] == "42px" && r.props["justify-content"] == "center" {
				hasCollapsed1100 = true
			}
		case strings.Contains(r.media, "max-width: 1100px") && r.sel == ".nav a.nav-group-link .group-label":
			if r.props["position"] == "absolute" && strings.Contains(r.props["clip"], "rect(") {
				hasCollapsed1100Label = true
			}
		case strings.Contains(r.media, "max-width: 1100px") && r.sel == ".nav-group-toggle":
			if r.props["display"] == "none" {
				hasCollapsed1100Toggle = true
			}
		case strings.Contains(r.media, "min-width: 1101px") && r.sel == `:root[data-side="min"] .nav a.nav-group-link`:
			if r.props["width"] == "42px" && r.props["justify-content"] == "center" {
				hasCollapsedMin = true
			}
		case strings.Contains(r.media, "min-width: 1101px") && r.sel == `:root[data-side="min"] .nav a.nav-group-link .group-label`:
			if r.props["position"] == "absolute" && strings.Contains(r.props["clip"], "rect(") {
				hasCollapsedMinLabel = true
			}
		case strings.Contains(r.media, "min-width: 1101px") && r.sel == `:root[data-side="min"] .nav-group-toggle`:
			if r.props["display"] == "none" {
				hasCollapsedMinToggle = true
			}
		case strings.Contains(r.media, "max-width: 700px") && r.sel == ".nav a.nav-group-link":
			if r.props["display"] == "none" {
				hasMobileHidden = true
			}
		case strings.Contains(r.media, "max-width: 700px") && r.sel == ".js .sidebar.nav-open .nav a.nav-group-link":
			if r.props["display"] == "flex" && r.props["justify-content"] == "flex-start" && r.props["width"] == "auto" {
				hasMobileOpen = true
			}
		case strings.Contains(r.media, "max-width: 700px") && r.sel == ".js .sidebar.nav-open .nav a.nav-group-link .group-label":
			if r.props["position"] == "static" && r.props["clip"] == "auto" {
				hasMobileOpenLabel = true
			}
		case strings.Contains(r.media, "max-width: 700px") && r.sel == ".js .sidebar.nav-open .nav-group-toggle":
			if r.props["display"] == "inline-grid" {
				hasMobileOpenToggle = true
			}
		}
	}
	for _, check := range []struct {
		ok   bool
		desc string
	}{
		{hasCollapsed1100, "10-responsive.css: missing collapsed @media (max-width: 1100px) .nav a.nav-group-link icon rule"},
		{hasCollapsed1100Label, "10-responsive.css: missing collapsed @media (max-width: 1100px) .nav a.nav-group-link .group-label clip rule"},
		{hasCollapsed1100Toggle, "10-responsive.css: missing collapsed @media (max-width: 1100px) .nav-group-toggle hide rule"},
		{hasCollapsedMin, `10-responsive.css: missing collapsed @media (min-width: 1101px) :root[data-side="min"] .nav a.nav-group-link icon rule`},
		{hasCollapsedMinLabel, `10-responsive.css: missing collapsed @media (min-width: 1101px) :root[data-side="min"] .nav a.nav-group-link .group-label clip rule`},
		{hasCollapsedMinToggle, `10-responsive.css: missing collapsed @media (min-width: 1101px) :root[data-side="min"] .nav-group-toggle hide rule`},
		{hasMobileHidden, "10-responsive.css: missing @media (max-width: 700px) .nav a.nav-group-link { display: none } rule"},
		{hasMobileOpen, "10-responsive.css: missing @media (max-width: 700px) .js .sidebar.nav-open .nav a.nav-group-link restore rule"},
		{hasMobileOpenLabel, "10-responsive.css: missing @media (max-width: 700px) .js .sidebar.nav-open .nav a.nav-group-link .group-label restore rule"},
		{hasMobileOpenToggle, "10-responsive.css: missing @media (max-width: 700px) .js .sidebar.nav-open .nav-group-toggle restore rule"},
	} {
		if !check.ok {
			t.Error(check.desc)
		}
	}

	e := newTestEnv(t)
	res, body := e.do(e.client(), http.MethodGet, "/", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /: status %d", res.StatusCode)
	}
	if strings.Contains(body, "group-chev") {
		t.Error("GET /: double chevron (.group-chev) must not be rendered inside nav-group-link")
	}
	for _, want := range []string{
		`<a class="nav-group-link" href="/system"><svg class="i" aria-hidden="true"><use href="#i-cog"/></svg><span class="group-label">System</span></a>`,
		`<a class="nav-group-link" href="/integrations"><svg class="i" aria-hidden="true"><use href="#i-layers"/></svg><span class="group-label">Integrations</span></a>`,
		`data-nav-toggle-section="system"`,
		`data-nav-toggle-section="integrations"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /: missing structured nav-group-link markup %s", want)
		}
	}
	for _, unwanted := range []string{`title="System"`, `title="Integrations"`, `title="Toggle section"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("GET /: redundant sidebar tooltip %s must not be rendered", unwanted)
		}
	}

	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var mainNav *html.Node
	walkHTML(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "nav" && attrVal(n, "id") == "main-nav" {
			mainNav = n
		}
	})
	if mainNav == nil {
		t.Fatal("GET /: missing #main-nav")
	}
	walkHTML(mainNav, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "button" && hasClass(n, "nav-group-toggle") {
			if hasAttribute(n, "title") {
				t.Errorf("nav-group-toggle %q must not have redundant title attribute", attrVal(n, "data-nav-toggle-section"))
			}
			if attrVal(n, "aria-label") == "" {
				t.Errorf("nav-group-toggle %q must keep aria-label", attrVal(n, "data-nav-toggle-section"))
			}
		}
		if n.Data == "a" {
			href := attrVal(n, "href")
			if hasAttribute(n, "title") && !strings.Contains(attrVal(n, "title"), "Found a bug") {
				t.Errorf("expanded sidebar nav link %q must not have redundant title attribute %q", href, attrVal(n, "title"))
			}
		}
	})

	navJS, err := fs.ReadFile(staticFS, "static/navigation.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(navJS), "syncTitles") || !strings.Contains(string(navJS), "autoTitle") {
		t.Error("navigation.js must only set auto titles on .nav a when sidebar is folded")
	}
}

// strict CSP enforces style-src 'self' (no 'unsafe-inline'), so any inline
// style="" attribute in a template is silently dropped by browsers.
func TestNoInlineStylesInTemplates(t *testing.T) {
	err := fs.WalkDir(templateFS, "templates", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return walkErr
		}
		b, err := fs.ReadFile(templateFS, path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), `style="`) || strings.Contains(string(b), `style='`) {
			t.Errorf("%s contains inline style attribute (blocked by style-src 'self' CSP)", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A payout can be undisclosed. It must remain a peer of the disclosure
// feed, and the researcher's reports and standing belong in a separate group.
func TestNavigationBoundaries(t *testing.T) {
	e, _, _ := newAccountsEnv(t)
	owner := map[string]string{
		"/1password": "sync", "/settings?tab=accounts": "sync", "/settings?tab=reports": "system",
		"/settings?tab=application": "system", "/settings/notifications": "system", "/logs": "system",
		"/api": "integrations", "/mcp": "integrations",
	}
	for _, tc := range []struct{ route, current string }{
		{"/paid", "/paid"},
		{"/disclosed", "/disclosed"},
		{"/reports/analytics", "/reports"},
		{"/standing", "/standing"},
		{"/settings", "/settings"},
		{"/settings?tab=display", "/settings?tab=display"},
		{"/settings?tab=reports", "/settings?tab=reports"},
		{"/settings?tab=accounts", "/settings?tab=accounts"},
		{"/settings?tab=application", "/settings?tab=application"},
		{"/email/stats", "/email"},
		{"/email/setup", "/email"},
		{"/match", "/match"},
		{"/methodology", "/queue"},
		{"/reports?status=needs_retest", "/reports"},
		{"/1password", "/1password"},
		{"/changes", "/changes"},
		{"/queue", "/queue"},
	} {
		t.Run(strings.TrimPrefix(tc.route, "/"), func(t *testing.T) {
			res, body := e.do(e.client(), http.MethodGet, tc.route, nil, http.Header{"Accept-Language": {"zh-CN"}})
			if res.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: %d", tc.route, res.StatusCode)
			}
			doc, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			nav := findNodes(doc, func(n *html.Node) bool { return attrVal(n, "id") == "main-nav" })
			if len(nav) != 1 {
				t.Fatalf("found %d main navigation regions", len(nav))
			}
			groups := map[string]string{}
			var section string
			var current []string
			walkHTML(nav[0], func(n *html.Node) {
				if n.Type != html.ElementNode {
					return
				}
				if hasClass(n, "group") {
					section = strings.TrimSpace(htmlNodeText(n))
				}
				if n.Data != "a" {
					return
				}
				path := attrVal(n, "href")
				if _, exists := groups[path]; exists {
					t.Errorf("duplicate navigation destination %s", path)
				}
				groups[path] = section
				if attrVal(n, "aria-current") == "page" {
					current = append(current, path)
				}
				if path == "/settings" && (n.Parent.Parent != nav[0] || !hasClass(n.Parent, "nav-group-head") || hasAttribute(n.Parent, "hidden")) {
					t.Error("sync must be a direct link independent of its disclosure")
				}
				if path == "/paid" && (hasClass(n, "sub") || !hasClass(n.Parent, "nav-collections")) {
					t.Error("the payout feed is nested")
				}
				if want := owner[path]; want != "" && attrVal(n.Parent, "data-nav-section") != want {
					t.Errorf("wrong parent for %s, want %s", path, want)
				}
			})
			if len(current) != 1 || current[0] != tc.current {
				t.Errorf("current links %v, want only %s", current, tc.current)
			}
			for _, paths := range [][]string{
				{"/programs", "/targets", "/invites", "/changes", "/match", "/email"},
				{"/paid", "/disclosed", "/stats"},
				{"/reports", "/standing"},
				{"/settings", "/system", "/integrations"},
			} {
				for _, path := range paths {
					if groups[path] == "" || groups[path] != groups[paths[0]] {
						t.Errorf("%s and %s must share a labelled section", path, paths[0])
					}
				}
			}
			if groups["/"] != "" || groups["/queue"] != "" || groups["/changes"] == groups["/paid"] ||
				groups["/reports"] == groups["/paid"] || groups["/reports"] == groups["/system"] || groups["/email"] == groups["/reports"] {
				t.Errorf("expected pinned overview and queue, separate project, platform, personal and administration sections: %v", groups)
			}
		})
	}
}
