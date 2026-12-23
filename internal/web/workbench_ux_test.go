package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/config"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestWorkbenchUX(t *testing.T) {
	t.Run("workbench cards use internal arrow, clickable headings, and semantic status pills", func(t *testing.T) {
		e := newTestEnv(t)
		for _, path := range []string{"/system", "/integrations"} {
			res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d", path, res.StatusCode)
			}
			if got := strings.Count(body, "<h1"); got != 1 {
				t.Errorf("%s: rendered %d <h1> elements, want 1", path, got)
			}
			if !strings.Contains(body, `<nav class="trail"`) {
				t.Errorf("%s: missing topbar breadcrumb trail", path)
			}
			_, afterGrid, ok := strings.Cut(body, `<section class="workbench-grid"`)
			if !ok {
				t.Fatalf("%s: missing workbench-grid", path)
			}
			grid, _, ok := strings.Cut(afterGrid, `</section>`)
			if !ok {
				t.Fatalf("%s: unclosed workbench-grid", path)
			}
			if strings.Contains(grid, "#i-external") {
				t.Errorf("%s: workbench cards still use #i-external on internal links", path)
			}
			if !strings.Contains(grid, `class="workbench-card-link"`) {
				t.Errorf("%s: workbench card headings are not clickable (.workbench-card-link)", path)
			}
			if !strings.Contains(grid, `class="workbench-status ok"`) {
				t.Errorf("%s: missing semantic .workbench-status.ok pill", path)
			}
		}
	})

	t.Run("integration subpages render single h1, breadcrumb trail, and aligned llm hero", func(t *testing.T) {
		e := newTestEnv(t)
		for _, path := range []string{"/api", "/mcp", "/scan", "/pojia", "/llm"} {
			res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d", path, res.StatusCode)
			}
			if got := strings.Count(body, "<h1"); got != 1 {
				t.Errorf("%s: rendered %d <h1> elements, want 1", path, got)
			}
			tbStart := strings.Index(body, `<div class="tb-title">`)
			omniStart := strings.Index(body, `<form class="omni"`)
			if tbStart < 0 || omniStart <= tbStart {
				t.Fatalf("%s: missing topbar structure", path)
			}
			topbar := body[tbStart:omniStart]
			if !strings.Contains(topbar, `<nav class="trail"`) || !strings.Contains(topbar, `href="/integrations"`) {
				t.Errorf("%s: topbar missing /integrations trail: %s", path, topbar)
			}
			if path == "/llm" {
				_, afterHero, ok := strings.Cut(body, `<header class="llm-hero">`)
				if !ok {
					t.Fatalf("/llm: missing .llm-hero")
				}
				hero, _, ok := strings.Cut(afterHero, `</header>`)
				if !ok {
					t.Fatalf("/llm: unclosed .llm-hero")
				}
				if !strings.Contains(hero, `integration-back`) {
					t.Errorf("/llm: .integration-back button is outside .llm-hero")
				}
			}
		}
	})

	t.Run("llm hero uses streamlined heading and on-demand info-tip", func(t *testing.T) {
		e := newTestEnv(t)
		res, body := e.do(e.client(), http.MethodGet, "/llm", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/llm: status %d", res.StatusCode)
		}
		_, afterHero, ok := strings.Cut(body, `<header class="llm-hero">`)
		if !ok {
			t.Fatal("/llm: missing .llm-hero")
		}
		hero, _, ok := strings.Cut(afterHero, `</header>`)
		if !ok {
			t.Fatal("/llm: unclosed .llm-hero")
		}
		if !strings.Contains(hero, `data-info-tip`) {
			t.Error("/llm hero is missing on-demand info-tip")
		}
		if strings.Contains(hero, `llm-eyebrow`) {
			t.Error("/llm hero still renders redundant .llm-eyebrow kicker")
		}
	})

	t.Run("scan recent table uses table-wrap and responsive cards", func(t *testing.T) {
		e := newTestEnv(t)
		ctx := t.Context()
		if err := e.store.MarkHandedOff(ctx, []store.ScanCandidate{{Target: "a.example.com", Platform: "bugcrowd", Handle: "opensea"}}, "task-ux-1"); err != nil {
			t.Fatal(err)
		}
		if err := e.store.SetHandoffState(ctx, "task-ux-1", "failed", 4, time.Now()); err != nil {
			t.Fatal(err)
		}

		res, body := e.do(e.client(), http.MethodGet, "/scan", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/scan: status %d", res.StatusCode)
		}
		if !strings.Contains(body, `<div class="table-wrap"><table class="cards scan-recent-table">`) {
			t.Errorf("/scan: recent table is not wrapped in .table-wrap with .cards.scan-recent-table")
		}
		for _, want := range []string{
			`<td class="c-check">`,
			`<td class="c-name mono small">`,
			`<td data-label="Platform">`,
			`<td class="c-wide small">`,
			`<td class="c-side">`,
			`data-label="When"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("/scan: missing responsive card cell marker %q", want)
			}
		}
	})

	t.Run("pojia report has breadcrumb trail and mobile heading", func(t *testing.T) {
		pojiaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": 1,
				"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "Report #123 summary"}}},
			})
		}))
		defer pojiaSrv.Close()

		e := newTestEnv(t, func(d *Deps) {
			d.PojiaURL = pojiaSrv.URL
			d.PojiaKey = config.Secret("pojia_fixture")
		})
		res, body := e.do(e.client(), http.MethodGet, "/pojia/report?id=123", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/pojia/report = %d", res.StatusCode)
		}
		if got := strings.Count(body, "<h1"); got != 1 {
			t.Errorf("/pojia/report rendered %d <h1> elements, want 1", got)
		}
		if !strings.Contains(body, `<h1 class="m-heading">`) {
			t.Error("/pojia/report missing .m-heading")
		}
		if !strings.Contains(body, `<nav class="trail"`) || !strings.Contains(body, `href="/pojia"`) || !strings.Contains(body, `href="/integrations"`) {
			t.Error("/pojia/report missing Integrations / POJIA breadcrumb trail")
		}
	})

	t.Run("integrations overhaul markers and llm field grid", func(t *testing.T) {
		e := newTestEnv(t, func(d *Deps) { d.Password = "ux-test-password" })
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if res, _ := e.do(c, http.MethodPost, "/login", url.Values{"password": {"ux-test-password"}, "next": {"/api"}}, nil); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("login: %d", res.StatusCode)
		}
		ctx := context.Background()
		if _, err := e.store.CreateAPIToken(ctx, "api", "api-tok", "sec-api"); err != nil {
			t.Fatal(err)
		}
		_, mcpEmptyBody := e.do(c, http.MethodGet, "/mcp", nil, nil)
		if !strings.Contains(mcpEmptyBody, `class="empty-state small"`) {
			t.Error("/mcp empty state missing .empty-state.small")
		}
		if _, err := e.store.CreateAPIToken(ctx, "mcp", "mcp-tok", "sec-mcp"); err != nil {
			t.Fatal(err)
		}

		_, apiBody := e.do(c, http.MethodGet, "/api", nil, nil)
		for _, want := range []string{"credential-scroll", "data-need-selection", "data-api-empty", "credential-bulk-actions"} {
			if !strings.Contains(apiBody, want) {
				t.Errorf("/api missing %q", want)
			}
		}
		if strings.Contains(apiBody, "api-auth-chip") {
			t.Error("/api still renders duplicate api-auth-chip")
		}

		_, mcpBody := e.do(c, http.MethodGet, "/mcp", nil, nil)
		for _, want := range []string{"credential-scroll", "data-need-selection"} {
			if !strings.Contains(mcpBody, want) {
				t.Errorf("/mcp missing %q", want)
			}
		}

		_, llmBody := e.do(c, http.MethodGet, "/llm", nil, nil)
		for _, want := range []string{`class="llm-title-row"`, `data-info-tip`, `href="/settings"`} {
			if !strings.Contains(llmBody, want) {
				t.Errorf("/llm missing %q", want)
			}
		}

		cssBytes, err := os.ReadFile("static/css/27-mcp.css")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range parseCSS(string(cssBytes), "27-mcp.css") {
			if r.sel == ".llm-config .acct-field" && strings.Contains(r.props["grid-template-columns"], "auto") {
				t.Errorf("27-mcp.css .llm-config .acct-field still has auto column: %q", r.props["grid-template-columns"])
			}
		}
	})
}
