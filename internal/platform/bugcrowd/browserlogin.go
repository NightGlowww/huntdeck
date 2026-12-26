package bugcrowd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// who starts the website login's errors.
const who = "bugcrowd: website login"

const bcPasscode = `input[data-huntdeck-passcode="1"]`

// WebHome is the page the login browser's Bugcrowd tab opens at.
const WebHome = defaultBaseURL + "/dashboard"

// browserLogin signs in with Chrome, in the shared login browser, as a
// person would on Bugcrowd's Okta page: the email with "Remember me"
// ticked, the password, then the authenticator app's code (Bugcrowd may
// ask which authenticator first, or for a passkey, from which it switches
// to the app). The browser's profile remembers the
// device, so later logins may skip steps; its cookies (bugcrowd.com, the
// identity service and Okta) are kept in the jar, saved across restarts.
func (c *Client) browserLogin(ctx context.Context) error {
	step := `(() => {
			if (location.protocol === 'chrome-error:') return 'neterror';
			const shown = e => !!e && e.getClientRects().length > 0 && getComputedStyle(e).visibility === 'visible';
			const visible = s => [...document.querySelectorAll(s)].find(shown);
			if (location.hostname === ` + jsString(c.base.Hostname()) + ` && !location.pathname.startsWith('/user/sign_in')) return 'in';
			if (location.origin !== ` + jsString(c.okta.Scheme+"://"+c.okta.Host) + `) return '';
			const err = [...document.querySelectorAll('.o-form-error-container .okta-form-infobox-error, .o-form-error-container [role=alert], .o-form-input-error')]
				.filter(shown).map(e => e.innerText.trim()).filter(Boolean)[0];
			const step = (() => {
				const field = visible('input[name="credentials.passcode"], input[autocomplete="one-time-code"]');
				for (const old of document.querySelectorAll('[data-huntdeck-passcode]')) old.removeAttribute('data-huntdeck-passcode');
				if (field) field.setAttribute('data-huntdeck-passcode', '1');
				if (visible('input[name=identifier]')) return field ? 'emailpw' : 'email';
				if (field) {
					const heading = [...document.querySelectorAll('h1, h2, h3, [role=heading], [data-se=o-form-head]')]
						.filter(shown).map(e => e.innerText).join(' ');
					if (/email|phone|sms|voice|okta verify|security key|biometric|passkey/i.test(heading)) {
						return ` + bcSwitch + ` ? 'switch' : 'unsupported';
					}
					if (field.autocomplete === 'one-time-code' || /google\s+authenticator|bugcrowd legacy otp/i.test(heading)) return 'code';
					return field.type === 'password' ? 'password' : 'code';
				}
				if (` + bcPicks + `.length) return 'choose';
				if (` + bcSwitch + `) return 'switch';
				if (` + bcCantVerify + `) return 'cant-verify';
				return '';
			})();
			// The passkey page's own failure ("The operation either timed
			// out or was not allowed") is why it's switched away from.
			return step && err && step !== 'switch' && step !== 'cant-verify' ? 'error:' + err : step;
		})()`
	f := weblogin.Flow{
		Who:      who,
		Start:    c.base.String() + "/user/sign_in",
		Step:     step,
		StepWait: 90 * time.Second,
		Timeout:  4 * time.Minute,
		Sites:    []*url.URL{c.base, c.identity, c.okta},
		Refused: func(msg, after string) error {
			if after == "" {
				return fmt.Errorf("%s: the sign-in page shows %q", who, msg)
			}
			return &weblogin.Rejection{Who: who, Msg: msg + " (after " + after + ")"}
		},
		Acts: map[string]weblogin.Act{
			"email": {Sends: "the email", Repeatable: true, Do: func(ctx context.Context, p weblogin.Page) error {
				if err := c.fillEmail(ctx, p); err != nil {
					return err
				}
				_ = p.Eval(ctx, rejectBugcrowdWebAuthnJS, nil)
				return c.clickBugcrowdSubmit(ctx, p, `input[name=identifier]`)
			}},
			"emailpw": {Sends: "the password", Do: func(ctx context.Context, p weblogin.Page) error {
				if err := c.fillEmail(ctx, p); err != nil {
					return err
				}
				if err := c.account.FillPassword(ctx, p, bcPasscode); err != nil {
					return err
				}
				p.Remember(ctx)
				_ = p.Eval(ctx, rejectBugcrowdWebAuthnJS, nil)
				return c.clickBugcrowdSubmit(ctx, p, bcPasscode)
			}},
			"password": {Sends: "the password", Do: func(ctx context.Context, p weblogin.Page) error {
				if err := p.Settle(ctx, time.Second); err != nil {
					return err
				}
				if err := c.account.FillPassword(ctx, p, bcPasscode); err != nil {
					return err
				}
				p.Remember(ctx)
				_ = p.Eval(ctx, rejectBugcrowdWebAuthnJS, nil)
				return c.clickBugcrowdSubmit(ctx, p, bcPasscode)
			}},
			// Okta asks for a passkey (security key or biometric) first
			// where the account has one: Chrome can't give it, so another
			// method is picked instead.
			"switch": {Sends: "the switch to another method", Repeatable: true, Do: func(ctx context.Context, p weblogin.Page) error {
				var ok bool
				if err := p.Eval(ctx, `(() => { const l = `+bcSwitch+`; if (!l) return false; l.setAttribute('data-huntdeck', 'switch'); return true })()`, &ok); err != nil {
					return err
				}
				if !ok {
					return errors.New("the passkey page has no other method to pick")
				}
				return p.Click(ctx, `[data-huntdeck=switch]`)
			}},
			"cant-verify": {Sends: "Can't verify?", Repeatable: true, Do: func(ctx context.Context, p weblogin.Page) error {
				_ = p.Eval(ctx, rejectBugcrowdWebAuthnJS, nil)
				var ok bool
				if err := p.Eval(ctx, `(() => {
					for (const old of document.querySelectorAll('[data-huntdeck="cant-verify"]')) old.removeAttribute('data-huntdeck');
					const l = `+bcCantVerify+`;
					if (!l) return false;
					l.setAttribute('data-huntdeck-cant-verify', '1');
					l.setAttribute('data-huntdeck', 'cant-verify');
					return true;
				})()`, &ok); err != nil {
					return err
				}
				if !ok {
					return errors.New("the verification page has no Can't verify link")
				}
				if err := p.Click(ctx, `[data-huntdeck=cant-verify]`); err != nil {
					return err
				}
				readyExpr := `(() => {
					if (location.hostname === ` + jsString(c.base.Hostname()) + ` && !location.pathname.startsWith('/user/sign_in')) return 'in';
					if (document.querySelector('input[name="credentials.passcode"], input[autocomplete="one-time-code"]')) return 'input';
					if (` + bcPicks + `.length) return 'choose';
					if (` + bcSwitch + `) return 'switch';
					return '';
				})()`
				if _, err := p.WaitFor(ctx, readyExpr, 500*time.Millisecond); err == nil {
					return nil
				}
				// Fallback JS click in case a transparent WebAuthn overlay intercepted pointer hit-testing.
				_ = p.Eval(ctx, `(() => { const el = document.querySelector('[data-huntdeck="cant-verify"]'); if (el) el.click(); })()`, nil)
				if _, err := p.WaitFor(ctx, readyExpr, 4500*time.Millisecond); err == nil {
					return nil
				}
				var stuckOnSecurityKey bool
				_ = p.Eval(ctx, `(() => {
					const h = [...document.querySelectorAll('h1, h2, h3, [role=heading], [data-se=o-form-head]')].map(e => e.innerText || '').join(' ');
					return /security key|biometric|passkey|webauthn/i.test(h) && !document.querySelector('input[name="credentials.passcode"]') && `+bcPicks+`.length === 0 && !`+bcSwitch+`;
				})()`, &stuckOnSecurityKey)
				if stuckOnSecurityKey {
					return &weblogin.Rejection{Who: who, Msg: "Okta requires a Security Key or Biometric Authenticator and offered no authenticator-app option; sign in via Settings > Browser"}
				}
				return nil
			}},
			"choose": {Sends: "the choice of authenticator", Repeatable: true, Do: func(ctx context.Context, p weblogin.Page) error {
				// The authenticator app, by its row's name: Google
				// Authenticator, or "Bugcrowd Legacy OTP" from before Okta.
				// A row is the Select button's nearest container that
				// names the method.
				// The widget animates its rows. Activate the actual control, not
				// the coordinates of a row that can still be moving.
				if err := p.Settle(ctx, 600*time.Millisecond); err != nil {
					return err
				}
				var ok bool
				err := p.Eval(ctx, `(() => {
					const rowOf = b => {
						let r = b.closest('.authenticator-row, [data-se=authenticator-row]');
						for (let e = b, i = 0; !r && e && i < 6; e = e.parentElement, i++) {
							if (e.innerText.trim() !== b.innerText.trim()) r = e;
						}
						return r || b;
					};
					const picks = `+bcPicks+`
						.map(e => e.matches('a,button') ? e : e.querySelector('a,button'))
						.filter(e => e && !e.disabled && e.getAttribute('aria-disabled') !== 'true' && getComputedStyle(e).visibility === 'visible' && e.getClientRects().length);
					const method = b => {
						const key = b.closest('[data-se=google_otp], [data-se=custom_otp]');
						if (key) return key.dataset.se;
						const t = rowOf(b).innerText;
						if (/okta verify|email|phone|sms|voice|security key|biometric|passkey/i.test(t)) return '';
						if (/google\s+authenticator/i.test(t)) return 'google_otp';
						return /bugcrowd legacy otp/i.test(t) ? 'custom_otp' : '';
					};
					const b = picks.find(b => method(b) === 'google_otp') || picks.find(b => method(b) === 'custom_otp');
					if (!b || location.origin !== `+jsString(c.okta.Scheme+"://"+c.okta.Host)+`) return false;
					b.click();
					return true;
				})()`, &ok)
				if err != nil {
					return err
				}
				if !ok {
					return &weblogin.Rejection{Who: who, Msg: noAppOption}
				}
				return nil
			}},
			"unsupported": {Do: func(context.Context, weblogin.Page) error {
				return &weblogin.Rejection{Who: who, Msg: noAppOption}
			}},
			"code": {Sends: "the 2FA code", Do: func(ctx context.Context, p weblogin.Page) error {
				code, err := c.account.Code(ctx)
				if err != nil {
					return err
				}
				// The user can change pages while a provider is answering.
				var at string
				if err := p.Eval(ctx, step, &at); err != nil {
					return err
				}
				if at != "code" {
					return errors.New("the authenticator page changed before code entry")
				}
				if err := p.Fill(ctx, bcPasscode, code); err != nil {
					return err
				}
				p.Remember(ctx)
				return c.clickBugcrowdSubmit(ctx, p, bcPasscode)
			}},
		},
	}
	return f.Run(ctx, c.host, Name, c.jar)
}

// fillEmail types the email and ticks "Remember me", so Okta knows the
// device next time.
func (c *Client) fillEmail(ctx context.Context, p weblogin.Page) error {
	if err := p.Settle(ctx, 2*time.Second); err != nil {
		return err
	}
	if err := p.Fill(ctx, `input[name=identifier]`, c.email); err != nil {
		return err
	}
	p.Tick(ctx, `input[name=rememberMe]`)
	p.Remember(ctx)
	return nil
}

// bcPicks is a script's list of the visible buttons on Okta's "Verify
// it's you with a security method" page: each method's Select.
const bcPicks = `[...document.querySelectorAll('.authenticator-row a, .authenticator-row button, [data-se=authenticator-row] a, [data-se=authenticator-row] button, [data-se=authenticator-button], a, button')]
	.filter(e => e.getClientRects().length > 0 && (e.closest('.authenticator-row, [data-se=authenticator-row], [data-se=authenticator-button]') || /^select$/i.test(e.innerText.trim())))`

// bcSwitch is a script's visible alternative-authenticator switch link, or
// null. Excludes "Can't verify?" and "Back to sign in" so switch keeps priority
// over cant-verify when both appear on the page.
const bcSwitch = `[...document.querySelectorAll('[data-se=switchAuthenticator], a, button')]
	.find(e => e.getClientRects().length > 0 && (e.matches('[data-se=switchAuthenticator]') || (/verify with something else|use another method|select another|other options|try another way/i.test(e.innerText) && !/can['\u2019]t verify|back to sign in/i.test(e.innerText))))`

// bcCantVerify is a script's visible "Can't verify?" link or button in newer
// Okta Identity Engine flows before "Verify with something else" is shown.
const bcCantVerify = `[...document.querySelectorAll('[data-se=cant-verify], [data-se=cantVerify], a, button')]
	.find(e => e.getClientRects().length > 0 && !e.hasAttribute('data-huntdeck-cant-verify') && (e.matches('[data-se=cant-verify], [data-se=cantVerify]') || /^can['\u2019]t verify\??$/i.test(e.innerText.trim())))`

const rejectBugcrowdWebAuthnJS = `(() => {
	try {
		if (!navigator.credentials || typeof navigator.credentials.get !== 'function' || navigator.credentials.__hdPatched) return;
		const origGet = navigator.credentials.get.bind(navigator.credentials);
		navigator.credentials.get = function(opts) {
			if (opts && opts.publicKey) {
				return Promise.reject(new DOMException('The operation either timed out or was not allowed.', 'NotAllowedError'));
			}
			return origGet(opts);
		};
		navigator.credentials.__hdPatched = true;
	} catch (e) {}
})()`

// jsString quotes s for a script.
func jsString(s string) string { return fmt.Sprintf("%q", s) }

const findBugcrowdSubmitJS = `((fieldSel) => {
	const field = document.querySelector(fieldSel);
	const scope = (field && field.closest('form')) || document;
	const shown = e => !!e && getComputedStyle(e).display !== 'none' && getComputedStyle(e).visibility !== 'hidden' && (e.offsetParent !== null || e.getClientRects().length > 0);
	const ok = e => shown(e) && !e.disabled && e.getAttribute('aria-disabled') !== 'true';
	return [...scope.querySelectorAll('input[type=submit], button[type=submit], [data-type="save"]')].find(ok) || null;
})`

// clickBugcrowdSubmit submits Okta's form by clicking its enabled submit
// control (the Remember-me tick before it can move focus off the input, leaving
// Enter ignored). It returns nil if already on Bugcrowd outside /user/sign_in,
// or falls back to refocusing fieldSel and pressing Enter when no enabled
// submit control is found.
func (c *Client) clickBugcrowdSubmit(ctx context.Context, p weblogin.Page, fieldSel string) error {
	doneExpr := `(location.hostname === ` + jsString(c.base.Hostname()) + ` && !location.pathname.startsWith('/user/sign_in'))`
	var leftSignIn bool
	_ = p.Eval(ctx, doneExpr, &leftSignIn)
	if leftSignIn {
		return nil
	}
	q, _ := json.Marshal(fieldSel)
	_, _ = p.WaitFor(ctx, `(`+doneExpr+` || `+findBugcrowdSubmitJS+`(`+string(q)+`)) ? 'ready' : ''`, 4*time.Second)
	_ = p.Eval(ctx, doneExpr, &leftSignIn)
	if leftSignIn {
		return nil
	}
	var marked bool
	_ = p.Eval(ctx, `(() => {
		for (const old of document.querySelectorAll('[data-huntdeck-bc-submit]')) old.removeAttribute('data-huntdeck-bc-submit');
		const btn = `+findBugcrowdSubmitJS+`(`+string(q)+`);
		if (!btn) return false;
		btn.setAttribute('data-huntdeck-bc-submit', '1');
		return true;
	})()`, &marked)
	if marked {
		return p.Click(ctx, `[data-huntdeck-bc-submit="1"]`)
	}
	_ = p.Eval(ctx, doneExpr, &leftSignIn)
	if leftSignIn {
		return nil
	}
	_ = p.Focus(ctx, fieldSel)
	return p.Press(ctx)
}

// browserSignIn runs the browser login, unless a refusal sticks or the
// last one failed too recently (weblogin.History), and records how it went.
func (c *Client) browserSignIn(ctx context.Context) error {
	err := c.logins.Login(ctx, c.browserLogin)
	if err != nil && !errors.Is(err, weblogin.ErrWaiting) {
		c.cred.Refused(err.Error(), weblogin.IsRejection(err))
	}
	return err
}
