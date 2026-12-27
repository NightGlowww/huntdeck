package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// A collapsed row must not imply everything is healthy just because a
// different credential or a more recent, smaller sync succeeded.
func TestScheduleSummaryKeepsIndependentFailures(t *testing.T) {
	now := time.Now()
	e := newTestEnv(t, func(d *Deps) {
		d.WebSyncs = nil
		d.Platforms[0].Credentials = func() []platform.Credential {
			return []platform.Credential{
				{Name: "API token", LastOK: &now},
				{Name: "Website login", LastFail: &now, Failure: "verification failed"},
			}
		}
	})
	for _, run := range []store.Run{{Mode: "full", Status: store.RunFailed}, {Mode: "quick", Status: store.RunOK}} {
		id, err := e.store.StartRun(t.Context(), "fake", run.Mode, "manual", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		run.ID = id
		if err := e.store.FinishRun(t.Context(), run); err != nil {
			t.Fatal(err)
		}
	}
	res, body := e.do(e.client(), http.MethodGet, "/settings", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("settings returned %d", res.StatusCode)
	}
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	row := firstClassNode(doc, "sched-main")
	if row == nil {
		t.Fatal("missing schedule overview")
	}
	for _, check := range []struct{ class, want string }{
		{"plan-health", "Verification failed"}, {"plan-notice", "Check full sync"},
	} {
		node := firstClassNode(row, check.class)
		if node == nil || strings.TrimSpace(htmlNodeText(node)) != check.want {
			t.Errorf("the collapsed row does not show %q", check.want)
		}
	}
}

// A partial full sync needs attention even if the quick sync succeeded.
// A previous listing alone must not be described as a verified connection.
func TestScheduleTriage(t *testing.T) {
	for _, tc := range []struct {
		name, status, want string
		off                bool
	}{
		{"partial full", store.RunPartial, "attention", false},
		{"failed full", store.RunFailed, "attention", false},
		{"last sync only", store.RunOK, "other", false},
		{"disabled with failure", store.RunFailed, "disabled", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t, func(d *Deps) { d.WebSyncs = nil })
			if tc.off {
				res, _ := e.do(e.client(), "POST", "/settings/platform", url.Values{
					"platform": {"fake"}, "quick_fake": {"15m"}, "full_fake": {"6h"},
				}, nil)
				if res.StatusCode != http.StatusSeeOther {
					t.Fatalf("disable platform: HTTP %d", res.StatusCode)
				}
			}
			for _, run := range []store.Run{{Mode: "full", Status: tc.status}, {Mode: "quick", Status: store.RunOK}} {
				id, err := e.store.StartRun(t.Context(), "fake", run.Mode, "manual", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				run.ID = id
				if err := e.store.FinishRun(t.Context(), run); err != nil {
					t.Fatal(err)
				}
			}
			_, body := e.do(e.client(), "GET", "/settings", nil, nil)
			doc := parseContractHTML(t, body)
			row := firstClassNode(doc, "sched-row")
			if row == nil || attrVal(row, "data-plan-state") != tc.want {
				t.Fatalf("expected the rendered platform in %q", tc.want)
			}
		})
	}
}
