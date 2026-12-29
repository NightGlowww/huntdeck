package web

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

func TestListUXGuards(t *testing.T) {
	t.Run("queue_copy_and_row_nav", func(t *testing.T) {
		e := newTestEnv(t, func(*Deps) {})
		if err := e.store.RefreshHuntQueue(context.Background(), time.Now()); err != nil {
			t.Fatal(err)
		}
		res, body := e.do(e.client(), http.MethodGet, "/queue", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("queue page: %d %.200s", res.StatusCode, body)
		}
		for i, row := range requireRankedQueueRows(t, body) {
			destination, err := url.Parse(attrVal(row, "data-href"))
			if err != nil || !strings.HasPrefix(destination.Path, "/programs/") || destination.Query().Get("tab") != "scope" || destination.Query().Get("target") == "" {
				t.Errorf("ranked row %d has no navigation to its selected target", i)
				continue
			}
			copied, linked := false, false
			walkHTML(row, func(n *html.Node) {
				if n.Type != html.ElementNode {
					return
				}
				if n.Data == "button" && attrVal(n, "data-copy-text") == destination.Query().Get("target") {
					copied = true
				}
				if n.Data == "a" && hasClass(n, "qtarget-link") && attrVal(n, "href") == attrVal(row, "data-href") {
					linked = true
				}
			})
			if !copied {
				t.Errorf("ranked row %d lacks a copy button for its own target", i)
			}
			if !linked {
				t.Errorf("ranked row %d lacks a target link matching row navigation", i)
			}
		}
	})

	t.Run("targets_i18n_and_live_total", func(t *testing.T) {
		b, err := os.ReadFile("templates/targets.html")
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if !strings.Contains(src, `<span class="total" role="status" aria-live="polite">`) {
			t.Error("targets.html .total lacks role=\"status\" aria-live=\"polite\"")
		}
		if strings.Contains(src, `<span class="upto">from</span>`) || !strings.Contains(src, `<span class="upto">{{T "from"}}</span>`) {
			t.Error("targets.html .upto must use {{T \"from\"}}")
		}
		if strings.Contains(src, `data-label="Score"`) || !strings.Contains(src, `data-label="{{T "Score"}}"`) {
			t.Error("targets.html c-score must use data-label=\"{{T \"Score\"}}\"")
		}
	})

	t.Run("sidebar_i18n_and_single_status_poll", func(t *testing.T) {
		b, err := os.ReadFile("static/navigation.js")
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, want := range []string{
			`t("Show the sidebar's names")`,
			`t("Fold the sidebar to its icons")`,
			`t("Unfold the sidebar")`,
			`t("Fold the sidebar")`,
		} {
			if !strings.Contains(src, want) {
				t.Errorf("navigation.js lacks %s", want)
			}
		}
		app, err := os.ReadFile("static/app.js")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(app), `fetch("/api/v1/status"`); got != 1 {
			t.Errorf("app.js has %d fetch(\"/api/v1/status\" calls, want 1", got)
		}
	})
}

// These helpers inspect rendered elements, not a particular attribute order.
// A heading alone cannot prove the data-bearing list branch rendered.
func parseContractHTML(t *testing.T, body string) *html.Node {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func contractElements(root *html.Node, tag, class string) []*html.Node {
	var out []*html.Node
	walkHTML(root, func(n *html.Node) {
		if n.Type == html.ElementNode && (tag == "" || n.Data == tag) && (class == "" || hasClass(n, class)) {
			out = append(out, n)
		}
	})
	return out
}

func contractText(root *html.Node) string {
	var out strings.Builder
	walkHTML(root, func(n *html.Node) {
		if n.Type == html.TextNode {
			out.WriteString(n.Data)
		}
	})
	return strings.TrimSpace(out.String())
}

func requireRankedQueueRows(t *testing.T, body string) []*html.Node {
	t.Helper()
	doc := parseContractHTML(t, body)
	var section *html.Node
	for _, h := range contractElements(doc, "h2", "") {
		if contractText(h) == "Start today" {
			t.Error("queue heading claims eligibility instead of ranking recorded candidates")
		}
		if contractText(h) == "Recommended targets" {
			for p := h.Parent; p != nil; p = p.Parent {
				if p.Type == html.ElementNode && p.Data == "section" {
					section = p
					break
				}
			}
		}
	}
	if section == nil {
		t.Fatal("missing ranked Recommended targets section")
	}
	tables := contractElements(section, "table", "qlist")
	if len(tables) != 1 {
		t.Fatalf("ranked section has %d target tables, want one", len(tables))
	}
	bodies := contractElements(tables[0], "tbody", "")
	if len(bodies) != 1 {
		t.Fatalf("ranked table has %d bodies, want one", len(bodies))
	}
	var rows []*html.Node
	for _, row := range contractElements(bodies[0], "tr", "") {
		if hasClass(row, "q-detail-row") {
			if hasAttr(row, "data-href") || len(contractElements(row, "details", "why-score")) != 1 {
				t.Fatal("a score disclosure must be separate from row navigation")
			}
			continue
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		t.Fatal("ranked fixture rendered no target rows")
	}
	return rows
}
