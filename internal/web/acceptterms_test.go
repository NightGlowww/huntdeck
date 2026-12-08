package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func TestProgramReadinessTermsButtonAndBadge(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	ctx := context.Background()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	no, yes := false, true

	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		return tx.SetRequirements(ctx, p.ID, platform.Requirements{Terms: true, TermsAccepted: &no})
	}); err != nil {
		t.Fatal(err)
	}
	res, body := e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET program = %d", res.StatusCode)
	}
	if !strings.Contains(body, `action="/programs/fake/acme/accept-terms"`) || !strings.Contains(body, "Accept rules of engagement") {
		t.Error("expected Accept rules of engagement button when terms pending")
	}
	if strings.Contains(body, "Rules accepted") {
		t.Error("unexpected Rules accepted badge when terms pending")
	}

	// API exposes terms_accepted: false.
	res, apiBody := e.do(c, http.MethodGet, "/api/v1/programs/fake/acme", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET API program = %d", res.StatusCode)
	}
	var progResp struct {
		Requirements *struct {
			Terms         bool  `json:"terms"`
			TermsAccepted *bool `json:"terms_accepted"`
		} `json:"requirements"`
	}
	if err := json.Unmarshal([]byte(apiBody), &progResp); err != nil {
		t.Fatal(err)
	}
	if progResp.Requirements == nil || !progResp.Requirements.Terms || progResp.Requirements.TermsAccepted == nil || *progResp.Requirements.TermsAccepted {
		t.Fatalf("unexpected API requirements: %+v", progResp.Requirements)
	}

	// Once accepted, badge renders and button disappears.
	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		return tx.SetRequirements(ctx, p.ID, platform.Requirements{Terms: true, TermsAccepted: &yes})
	}); err != nil {
		t.Fatal(err)
	}
	_, body = e.do(c, http.MethodGet, "/programs/fake/acme", nil, nil)
	if !strings.Contains(body, "Rules accepted") {
		t.Error("expected Rules accepted badge")
	}
	if strings.Contains(body, "Accept rules of engagement") {
		t.Error("unexpected Accept rules of engagement button when already accepted")
	}

	// Chinese localization renders without raw English fallback.
	_, zhBody := e.do(c, http.MethodGet, "/programs/fake/acme", nil, http.Header{"Accept-Language": {"zh-CN"}})
	if !strings.Contains(zhBody, "已接受规则") {
		t.Error("zh page missing 已接受规则 badge")
	}
}

func TestAcceptTermsEndpoints(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	for _, tc := range []struct {
		back, wantLoc string
		err           error
		apiStatus     int
	}{
		{"/programs/fake/acme?tab=scope", "/programs/fake/acme?tab=scope&msg=terms-accepted", nil, http.StatusOK},
		{"/programs/fake/acme", "/programs/fake/acme?msg=terms-accepting", ErrStillAccepting, http.StatusAccepted},
		{"//elsewhere.example/x", "/programs/fake/acme?err=terms-not-found", store.ErrNotFound, http.StatusNotFound},
		{"https://elsewhere.example/", "/programs/fake/acme?err=terms-cannot", ErrCannotAcceptTerms, http.StatusNotFound},
		{"", "/programs/fake/acme?err=terms-off", ErrPlatformDisabled, http.StatusConflict},
		{"/programs/fake/acme", "/programs/fake/acme?err=terms-failed", errors.New("gobugfree: HTTP 500"), http.StatusBadGateway},
	} {
		e.poller.acceptTermsErr = tc.err
		res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/accept-terms", url.Values{"back": {tc.back}}, nil)
		if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != tc.wantLoc {
			t.Errorf("back %q, %v: %d to %q, want %q", tc.back, tc.err, res.StatusCode, res.Header.Get("Location"), tc.wantLoc)
		}
		if res, body := e.do(c, http.MethodPost, "/api/v1/programs/fake/acme/accept-terms", nil, nil); res.StatusCode != tc.apiStatus {
			t.Errorf("API, %v: %d %s, want %d", tc.err, res.StatusCode, body, tc.apiStatus)
		}
	}
	if n := len(e.poller.acceptedTerms); n != 12 || e.poller.acceptedTerms[0] != "fake/acme" {
		t.Errorf("acceptedTerms = %v", e.poller.acceptedTerms)
	}

	// Only by POST, and not cross-site.
	if res, _ := e.do(c, http.MethodGet, "/programs/fake/acme/accept-terms", nil, nil); res.StatusCode == http.StatusSeeOther {
		t.Error("GET accepted terms")
	}
	res, _ := e.do(c, http.MethodPost, "/programs/fake/acme/accept-terms", url.Values{}, http.Header{"Sec-Fetch-Site": {"cross-site"}})
	if res.StatusCode != http.StatusForbidden || len(e.poller.acceptedTerms) != 12 {
		t.Errorf("cross-site POST: %d, acceptedTerms %d", res.StatusCode, len(e.poller.acceptedTerms))
	}

	_, body := e.do(c, http.MethodGet, "/programs/fake/acme?msg=terms-accepted", nil, nil)
	if !strings.Contains(body, "Rules of engagement accepted") {
		t.Error("flash msg=terms-accepted missing")
	}
	_, body = e.do(c, http.MethodGet, "/programs/fake/acme?err=terms-failed", nil, nil)
	if !strings.Contains(body, "didn&#39;t accept the rules of engagement") {
		t.Error("flash err=terms-failed missing")
	}
}

func TestSettingsAutoAcceptRulesToggle(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	ctx := context.Background()
	p, err := e.store.Program(ctx, "fake", "acme")
	if err != nil {
		t.Fatal(err)
	}
	no := false
	if err := e.store.Write(ctx, func(tx *store.Tx) error {
		return tx.SetRequirements(ctx, p.ID, platform.Requirements{Terms: true, TermsAccepted: &no})
	}); err != nil {
		t.Fatal(err)
	}

	res, body := e.do(c, http.MethodGet, "/settings", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /settings = %d", res.StatusCode)
	}
	for _, want := range []string{`name="terms" value="fake"`, `name="terms_enabled_fake" value="1" form="sched" aria-label="Automatically accept fake rules of engagement" checked`, "Auto-accept rules", "1 pending"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /settings missing %q", want)
		}
	}

	_, zhBody := e.do(c, http.MethodGet, "/settings", nil, http.Header{"Accept-Language": {"zh-CN"}})
	for _, want := range []string{"自动接受测试规则", "1 个待接受"} {
		if !strings.Contains(zhBody, want) {
			t.Errorf("GET /settings (zh) missing %q", want)
		}
	}

	form := url.Values{
		"platform":     {"fake"},
		"enabled_fake": {"1"},
		"quick_fake":   {"15m"},
		"full_fake":    {"6h"},
		"terms":        {"fake"},
	}
	res, _ = e.do(c, http.MethodPost, "/settings/platform", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /settings/platform disable = %d", res.StatusCode)
	}
	if on, err := e.store.AutoAcceptTermsEnabled(ctx, "fake"); err != nil || on {
		t.Fatalf("AutoAcceptTermsEnabled after disable = %v, %v", on, err)
	}

	form.Set("terms_enabled_fake", "1")
	res, _ = e.do(c, http.MethodPost, "/settings/platform", form, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /settings/platform enable = %d", res.StatusCode)
	}
	if on, err := e.store.AutoAcceptTermsEnabled(ctx, "fake"); err != nil || !on {
		t.Fatalf("AutoAcceptTermsEnabled after enable = %v, %v", on, err)
	}
	if e.poller.wakeCount == 0 {
		t.Error("expected poller.WakeAutoAccept() when enabling Auto-accept rules")
	}
}
