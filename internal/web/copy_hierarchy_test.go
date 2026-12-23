package web

import (
	"net/http"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// TestUIHierarchyAndCopy guards the streamlined interface rules:
// - accessible on-demand info-tips (button[data-info-tip], aria-expanded, aria-label, role=tooltip)
// - redundant slogans, kickers, and duplicate microcopy stay removed
// - required labels and destructive confirmations stay directly visible
func TestUIHierarchyAndCopy(t *testing.T) {
	t.Run("info-tip markup and accessibility on key pages", func(t *testing.T) {
		e := newTestEnv(t)
		for _, lang := range []string{"en", "zh"} {
			wantLabel := "More information"
			if lang == "zh" {
				wantLabel = "更多信息"
			}
			for _, path := range []string{"/queue", "/match", "/settings?tab=reports", "/settings?tab=display", "/scan", "/llm", "/mcp", "/logs", "/settings/notifications"} {
				res, body := e.do(e.client(), http.MethodGet, path, nil, http.Header{"Cookie": {"hd_lang=" + lang}})
				if res.StatusCode != http.StatusOK {
					t.Fatalf("%s (%s): status %d", path, lang, res.StatusCode)
				}
				doc, err := html.Parse(strings.NewReader(body))
				if err != nil {
					t.Fatalf("%s (%s): parse HTML: %v", path, lang, err)
				}
				var btns, tips int
				walkHTML(doc, func(n *html.Node) {
					if n.Type != html.ElementNode {
						return
					}
					if n.Data == "button" && hasAttribute(n, "data-info-tip") {
						btns++
						if attrVal(n, "type") != "button" {
							t.Errorf("%s (%s): info-tip button missing type=button", path, lang)
						}
						if attrVal(n, "aria-expanded") != "false" {
							t.Errorf("%s (%s): info-tip button aria-expanded=%q, want false", path, lang, attrVal(n, "aria-expanded"))
						}
						if attrVal(n, "aria-label") != wantLabel {
							t.Errorf("%s (%s): info-tip button aria-label=%q, want %q", path, lang, attrVal(n, "aria-label"), wantLabel)
						}
					}
					if hasClass(n, "info-tip-pop") && attrVal(n, "role") == "tooltip" && hasAttribute(n, "hidden") {
						tips++
					}
				})
				if btns == 0 || btns != tips {
					t.Errorf("%s (%s): found %d info-tip buttons and %d tooltip popovers, want equal non-zero", path, lang, btns, tips)
				}
			}
		}
	})

	t.Run("redundant slogans and microcopy removed", func(t *testing.T) {
		pwEnv := newTestEnv(t, func(d *Deps) { d.Password = "secret" })
		res, login := pwEnv.do(pwEnv.client(), http.MethodGet, "/login", nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("/login: %d", res.StatusCode)
		}
		for _, gone := range []string{"Enter your password to continue", "Your browser will remember you for 30 days.", "Protected instance"} {
			if strings.Contains(login, gone) {
				t.Errorf("/login still contains redundant copy %q", gone)
			}
		}
		if !strings.Contains(login, `Access password`) {
			t.Error("/login lost visible form label Access password")
		}

		e := newTestEnv(t)
		for _, tc := range []struct {
			path string
			gone []string
		}{
			{"/queue", []string{"Today's hunt list", "Show one top target per program to keep the first screen diverse."}},
			{"/programs", []string{"The ticks copy as platform/handle, one per line."}},
			{"/targets", []string{"The ticks copy as plain text, one per line."}},
			{"/disclosed", []string{"The ticks copy as links, one per line."}},
			{"/llm", []string{"Optional capabilities", "three values", "one job, nothing else"}},
			{"/pojia", []string{"click one to search it", "described features, matched to history"}},
			{"/reports/new", []string{"The severity you submitted it as"}},
			{"/system", []string{"workbench-kicker"}},
			{"/integrations", []string{"workbench-kicker", "Scanner handoff is optional"}},
		} {
			r, body := e.do(e.client(), http.MethodGet, tc.path, nil, nil)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("%s: status %d", tc.path, r.StatusCode)
			}
			for _, g := range tc.gone {
				if strings.Contains(body, g) {
					t.Errorf("%s still contains removed redundant copy %q", tc.path, g)
				}
			}
		}
	})

	t.Run("destructive confirmations remain visible", func(t *testing.T) {
		e := newTestEnv(t)
		_, repSet := e.do(e.client(), http.MethodGet, "/settings?tab=reports", nil, nil)
		if !strings.Contains(repSet, `data-confirm="Remove all stored report write-ups`) {
			t.Error("/settings?tab=reports lost destructive confirmation for clear-bodies")
		}
		_, logs := e.do(e.client(), http.MethodGet, "/logs", nil, nil)
		if !strings.Contains(logs, `data-confirm="Clear all runtime log entries from memory?"`) {
			t.Error("/logs lost destructive confirmation for clear logs")
		}
	})
}
