package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestDecisionReturnStaysInTheSelection(t *testing.T) {
	for _, raw := range []string{"https://example.com/queue", "//example.com/queue", "javascript:alert(1)", "/logout", "/programs/../logout", "/programs/%2e%2e/login", "/programs/a/%00"} {
		if got := safeDecisionReturn(raw); got != "" {
			t.Errorf("unsafe return %q accepted as %q", raw, got)
		}
	}
	for _, raw := range []string{"/queue?platform=fake&one=1&page=2", "/programs/fake/acme?tab=scope&target=api.example.com#scope"} {
		if got := safeDecisionReturn(raw); got != raw {
			t.Errorf("selection lost: %q -> %q", raw, got)
		}
	}
}

func TestScopeDecisionTargetIsExactAndContextSurvives(t *testing.T) {
	d := programData{P: &store.ProgramDetail{ProgramRef: store.ProgramRef{Platform: "fake", Handle: "acme"}}, InScope: []store.EntryView{
		{ID: 1, InScope: true, AssetType: "url", Identifier: "https://api.example.com/v1", Targets: []scope.Target{{Kind: "url", Value: "https://api.example.com/v1"}, {Kind: "domain", Value: "api.example.com"}}},
		{ID: 2, InScope: true, AssetType: "wildcard", Identifier: "*.other.example.com", Targets: []scope.Target{{Kind: "wildcard", Value: "*.other.example.com"}}},
	}}
	back := "/queue?one=1&scanned=no&page=2"
	q := url.Values{"tab": {"scope"}, "target": {"api.example.com"}, "target_kind": {"domain"}, "from": {back}}
	r := httptest.NewRequest(http.MethodGet, "/programs/fake/acme?"+q.Encode(), nil)
	v := d.scopeView(r)
	if v.Total != 1 || len(v.Rows) != 1 || v.Rows[0].ID != 1 {
		t.Fatalf("selected target broadened: %d matching, %d shown", v.Total, len(v.Rows))
	}
	for _, raw := range []string{v.CopyURL, v.OrderURL, v.AllURL, v.ClearURL} {
		u, err := url.Parse(raw)
		if err != nil || u.Query().Get("target") != "api.example.com" || u.Query().Get("from") != back {
			t.Errorf("context lost from %q", raw)
		}
	}
	u, _ := url.Parse(v.ScanURL)
	if u.Query().Get("program") != "fake/acme" || u.Query().Get("target") != "api.example.com" || u.Query().Get("from") != r.URL.RequestURI() {
		t.Errorf("handoff lost selection: %s", v.ScanURL)
	}
	q.Set("target", "missing.example.net")
	if got := d.scopeView(httptest.NewRequest(http.MethodGet, "/programs/fake/acme?"+q.Encode(), nil)); got.Total != 0 {
		t.Fatal("missing target fell back to the whole program")
	}
}

func TestProgramReadinessPrecedesTargetActions(t *testing.T) {
	e := newTestEnv(t)
	for _, tab := range []string{"overview", "scope", "policy"} {
		res, body := e.do(e.client(), http.MethodGet, "/programs/fake/acme?tab="+tab, nil, nil)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", tab, res.StatusCode)
		}
		readiness, actions := strings.Index(body, `class="program-readiness"`), strings.Index(body, `class="ph-actions"`)
		if readiness < 0 || actions <= readiness {
			t.Fatalf("%s: recorded rules are not before target actions", tab)
		}
		if !strings.Contains(body[readiness:actions], "ID check") || !strings.Contains(body[readiness:actions], "Signal 3.0") || !strings.Contains(body[readiness:actions], "Review full requirements") {
			t.Errorf("%s: readiness lacks recorded requirements or their source", tab)
		}
	}
}

func TestReadinessKeepsRestrictionsWithoutClaimingEligibility(t *testing.T) {
	d := programData{Before: []testRule{{Kind: "header", Copy: "X-Test: <researcher>"}, {Kind: "auto", Alert: true}, {Kind: "rate"}, {Kind: "rate"}}}
	got := d.ReadinessItems()
	if len(got) != 3 || got[0].Key != "No automated tools" || !got[0].Alert {
		t.Fatalf("restrictions not prioritized/deduplicated: %+v", got)
	}
	if got[2].Value != "X-Test: <researcher>" {
		t.Fatalf("header instruction lost: %+v", got)
	}
}

// A restriction and a notice can both have the same generic kind. Preserve
// their meanings and never promise credentials for a self-registration rule.
func TestReadinessShowsTheActualRestriction(t *testing.T) {
	d := programData{Before: []testRule{
		{Kind: "creds", Title: "Self-service signup available", FromPolicy: true},
		{Kind: "warn", Title: "Phone number or OTP required", Alert: true},
		{Kind: "warn", Title: "Phone number or OTP required", Alert: true},
		{Kind: "auto", Title: "AI agents prohibited", Alert: true},
	}}
	got := d.ReadinessItems()
	if len(got) != 3 || got[2].Key != "Self-service signup available" {
		t.Fatalf("wrong or repeated conditions: %+v", got)
	}
	if !got[0].Alert || !got[1].Alert || got[0].Key != "Phone number or OTP required" || got[1].Key != "AI agents prohibited" {
		t.Fatalf("specific restrictions not visible first: %+v", got)
	}
}

// A policy excerpt about test accounts does not promise platform credentials.
func TestReadinessKeepsPolicyQuotesInTheDetails(t *testing.T) {
	d := programData{Before: []testRule{
		{Kind: "creds", FromPolicy: true, Title: "Create separate test accounts"},
		{Kind: "warn", FromPolicy: true, Alert: true, Title: "Policy forbids: spam"},
	}}
	got := d.ReadinessItems()
	if len(got) != 2 || got[0].Key != "Policy forbids: spam" || got[1].Key != "Test account instructions" {
		t.Fatalf("policy context lost or excerpt duplicated: %+v", got)
	}
}
