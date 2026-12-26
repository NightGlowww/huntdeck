package web

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// A poll can finish long after the Accounts page was opened. Exercise the
// normal status watcher and tab restoration against just the fixture server.
func TestAccountStatusBrowser(t *testing.T) {
	path, err := browser.Find("")
	if err != nil {
		t.Skip("Chrome not installed")
	}
	var cred platform.CredentialState
	var lookups atomic.Int32
	e, saved, _ := newOnePasswordSavedEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_fixture",
		"BC_EMAIL":                 "demo@example.com", "BC_PASSWORD": "fixture", "BC_TOTP_SECRET": "op://vault/login/otp?attribute=otp",
	}, func(d *Deps) {
		d.Language = "zh"
		d.OnePassword = &fakeOnePasswordClient{}
		d.Platforms = []PlatformInfo{{Name: "bugcrowd", Credentials: func() []platform.Credential { return []platform.Credential{cred.Report("Website login")} }}}
	})
	saved.SetOnePasswordResolver(func(context.Context, string) (string, error) {
		lookups.Add(1)
		return "", errors.New("unexpected vault read")
	})
	cred.Accepted()
	ctx, cancel := context.WithTimeout(t.Context(), 55*time.Second)
	defer cancel()
	b, err := browser.Start(ctx, browser.Options{Path: path, Headless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	p, err := b.NewPage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wait := func(expr string, d time.Duration) {
		t.Helper()
		if _, err := p.WaitFor(ctx, expr+" ? 'ready' : ''", d); err != nil {
			t.Fatalf("expected %s: %v", expr, err)
		}
	}
	act := func(expr string) {
		t.Helper()
		if err := p.Eval(ctx, expr, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Navigate(ctx, e.srv.URL+"/settings?tab=accounts#acct-bugcrowd"); err != nil {
		t.Fatal(err)
	}
	wait(`document.readyState==="complete" && performance.getEntriesByType("resource").some(r=>r.name.endsWith("/api/v1/status"))`, 8*time.Second)
	act(`window.card=document.getElementById("acct-bugcrowd");window.rail=document.querySelector('[data-rail-state="bugcrowd"]');
 window.matchesStatus=(key,count)=>card.dataset.configState===key&&rail.title===rail.textContent&&rail.textContent===card.querySelector("[data-connection-state]").textContent&&document.querySelector(".account-status > :last-child b").textContent===count;
 window.draft=document.getElementById("acct-BC_EMAIL");draft.value="draft@example.com";draft.focus()`)
	wait(`matchesStatus("Connected","0")&&document.activeElement===draft`, 5*time.Second)
	id, err := e.store.StartRun(ctx, "bugcrowd", "quick", "scheduled", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cred.Refused("fixture failure", false)
	if err := e.store.FinishRun(ctx, store.Run{ID: id, Status: store.RunFailed}); err != nil {
		t.Fatal(err)
	}
	wait(`matchesStatus("Needs attention","1")&&card.querySelector("[data-config-signin] .failed")`, 21*time.Second)
	cred.Accepted()
	act(`document.dispatchEvent(new Event("visibilitychange"))`)
	wait(`matchesStatus("Connected","0")&&card.querySelector("[data-config-signin] .ok")&&draft.isConnected&&document.activeElement===draft&&draft.value==="draft@example.com"`, 6*time.Second)
	if lookups.Load() != 0 {
		t.Errorf("page updates made %d vault calls", lookups.Load())
	}
}
