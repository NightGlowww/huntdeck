package web

import (
	"net/http"
	"os"
	"strings"
	"testing"
)

// TestUXPolish pins the SEC-425 full-site UI/UX fixes so they do not regress:
// clean error SVG class, single <h1> on key pages, localized /match and program
// email segments, styled .flash.note, and unified keyboard shortcut dialog.
func TestUXPolish(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()

	t.Run("error page SVG has .i base class", func(t *testing.T) {
		res, body := e.do(c, http.MethodGet, "/no-such-page-ux-polish", nil, nil)
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", res.StatusCode)
		}
		if !strings.Contains(body, `<svg class="i big-i" aria-hidden="true"><use href="#i-alert"/></svg>`) {
			t.Error("error page alert SVG is missing the .i base class")
		}
	})

	t.Run("single h1 across key pages", func(t *testing.T) {
		for _, lang := range []string{"en", "zh"} {
			for _, path := range []string{
				"/queue",
				"/stats",
				"/reports",
				"/reports/analytics",
				"/standing",
				"/email",
				"/email/stats",
				"/email/setup",
			} {
				_, body := e.do(c, http.MethodGet, path, nil, http.Header{"Cookie": {"hd_lang=" + lang}})
				if got := strings.Count(body, "<h1"); got != 1 {
					t.Errorf("%s (%s): rendered %d <h1> elements, want 1", path, lang, got)
				}
			}
		}
	})

	t.Run("match empty state and zh labels", func(t *testing.T) {
		_, body := e.do(c, http.MethodGet, "/match", nil, http.Header{"Cookie": {"hd_lang=zh"}})
		if !strings.Contains(body, `match-empty`) {
			t.Error("/match without query is missing .match-empty guidance")
		}
		if !strings.Contains(body, "对照所有已存项目检查目标") {
			t.Error("/match (zh) empty state heading is not localized")
		}
		tmpl, err := os.ReadFile("templates/match.html")
		if err != nil {
			t.Fatal(err)
		}
		src := string(tmpl)
		if !strings.Contains(src, `template "kind-name"`) {
			t.Error("match.html should render .Via.Kind with kind-name template")
		}
		if !strings.Contains(src, `data-label=`) {
			t.Error("match.html table cells are missing mobile data-label attributes")
		}
		if !strings.Contains(src, `data-copy-text=`) {
			t.Error("match.html is missing inline copy buttons")
		}
	})

	t.Run("program email newsletter segments are localized", func(t *testing.T) {
		tmpl, err := os.ReadFile("templates/partials/program-email.html")
		if err != nil {
			t.Fatal(err)
		}
		src := string(tmpl)
		if !strings.Contains(src, `title="{{T .Title}}">{{T .Label}}`) {
			t.Error("program-email.html .NLSegments must translate Title and Label via T")
		}
	})

	t.Run("reports live status and forms flash note CSS", func(t *testing.T) {
		repTmpl, err := os.ReadFile("templates/reports.html")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(repTmpl), `role="status" aria-live="polite"`) {
			t.Error("reports.html active filter total is missing role=status aria-live=polite")
		}
		formsCSS, err := os.ReadFile("static/css/09-forms.css")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(formsCSS), ".flash.note") {
			t.Error("09-forms.css is missing .flash.note styling")
		}
	})

	t.Run("unified keyboard shortcuts without duplicate keyhelp", func(t *testing.T) {
		appJS, err := os.ReadFile("static/app.js")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(appJS), "keyhelp") {
			t.Error("app.js still contains duplicate .keyhelp dialog code")
		}
		keysJS, err := os.ReadFile("static/keys.js")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(keysJS), "#main-nav a[data-go]") || !strings.Contains(string(keysJS), "link.dataset.go") {
			t.Error("keys.js must use the shortcuts of the rendered navigation")
		}
		_, body := e.do(c, http.MethodGet, "/", nil, nil)
		keys := map[string]string{}
		for _, a := range mainNavLinks(t, body) {
			if key := attrVal(a, "data-go"); key != "" {
				if prior, ok := keys[key]; ok {
					t.Errorf("duplicate shortcut %q already used by %s", key, prior)
				}
				keys[key] = attrVal(a, "href")
			}
		}
		for k, href := range map[string]string{"q": "/queue", "r": "/reports", "e": "/email", "a": "/api", ",": "/settings", "s": "/stats"} {
			if keys[k] != href {
				t.Errorf("shortcut %q goes to %q, want %s", k, keys[k], href)
			}
		}
	})

	t.Run("targets copy button sits in c-target and c-open stays single-icon", func(t *testing.T) {
		tmpl, err := os.ReadFile("templates/targets.html")
		if err != nil {
			t.Fatal(err)
		}
		src := string(tmpl)
		if !strings.Contains(src, `<td class="c-target asset"`) || !strings.Contains(src, `<div class="qtarget"><span class="tval">{{.Value}}</span><button type="button" class="icon-btn qcopy"`) {
			t.Error("targets.html must place the inline qcopy button inside td.c-target .qtarget")
		}
		if !strings.Contains(src, `<td class="c-open">{{template "open-ext" .Program}}</td>`) {
			t.Error("targets.html td.c-open must contain only the single open-ext link")
		}
		css, err := os.ReadFile("static/css/20-lists.css")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(css), ".tlist td.c-open") {
			t.Error("20-lists.css must not override .tlist td.c-open (keep shared 44px .flist .c-open)")
		}
	})
}
