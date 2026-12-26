package web

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/browser"
)

func TestOTPDemandBrowser(t *testing.T) {
	path, err := browser.Find("")
	if err != nil {
		t.Skip("Chrome not installed")
	}
	e, saved, _ := newOnePasswordSavedEnv(t, map[string]string{
		"HUNTDECK_1PASSWORD_TOKEN": "ops_demo",
		"BC_EMAIL":                 "example@example.com", "BC_PASSWORD": "demo", "BC_TOTP_SECRET": "op://vault/login/otp?attribute=otp",
		"H1_TOTP_SECRET": "op://vault/other/otp?attribute=otp",
	}, func(d *Deps) {
		d.Browser = &fakeClipboardBrowser{tabs: []string{"hackerone", "bugcrowd"}}
		d.Language = "zh"
		d.OnePassword = &fakeOnePasswordClient{}
	})
	var calls atomic.Int32
	saved.SetOnePasswordResolver(func(_ context.Context, ref string) (string, error) {
		calls.Add(1)
		if ref == "op://vault/login/otp?attribute=otp" {
			return "012345", nil
		}
		return "", errors.New("provider-error-not-for-display")
	})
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
	wait := func(expr string) {
		t.Helper()
		if _, err := p.WaitFor(ctx, expr+" ? 'ready' : ''", 7*time.Second); err != nil {
			t.Fatalf("expected UI condition %s: %v", expr, err)
		}
	}
	act := func(expr string) {
		t.Helper()
		if err := p.Eval(ctx, expr, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, tab := range []string{"accounts", "browser"} {
		before := calls.Load()
		if err := p.Navigate(ctx, e.srv.URL+"/settings?tab="+tab+"#acct-bugcrowd"); err != nil {
			t.Fatal(err)
		}
		wait(`document.readyState==="complete"&&document.querySelectorAll("[data-otp-request]").length===2`)
		act(`window.bc=document.querySelector('[data-otp-field="BC_TOTP_SECRET"]');window.h1=document.querySelector('[data-otp-field="H1_TOTP_SECRET"]');
    window.btn=bc.querySelector('[data-otp-request]');window.txt=bc.querySelector('[data-otp-code]');window.advance=()=>{let n=Date.now();Date.now=()=>n+65000;document.dispatchEvent(new Event("visibilitychange"))};advance()`)
		wait(`btn.offsetWidth>0 && !txt.offsetWidth && !bc.querySelector('[data-otp-copy]').offsetWidth`)
		if calls.Load() != before {
			t.Fatal("mount or idle timer fetched the vault")
		}
		act(`btn.click();btn.click()`)
		wait(`txt.textContent==="012 345" && !btn.offsetWidth && bc.querySelector('[data-otp-copy]').offsetWidth>0`)
		if calls.Load() != before+1 {
			t.Fatal("clicks did not coalesce")
		}
		act(`advance()`)
		wait(`!txt.textContent&&btn.offsetWidth>0&& !bc.querySelector('[data-otp-copy]').offsetWidth`)
		if calls.Load() != before+1 {
			t.Fatal("expiration auto-fetched a vault code")
		}
		act(`h1.querySelector('[data-otp-request]').click()`)
		wait(`!h1.querySelector('[data-otp-feedback]').hidden&&h1.querySelector('[data-otp-request]').disabled===false`)
		act(`advance();advance();advance()`)
		wait(`!document.body.innerText.includes("provider-error-not-for-display")`)
		if calls.Load() != before+2 {
			t.Fatal("a failed lookup retried without a user action")
		}
		t.Logf("%s: no idle lookups, one request on double-click, manual retry only", tab)
	}
}
