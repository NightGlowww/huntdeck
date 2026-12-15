package cyberbay

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/sessionjar"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

const who = "cyberbay: website login"

var errRecaptchaChallenge = errors.New("reCAPTCHA challenge appeared; open Settings > Browser to complete sign-in, or set CYBERBAY_TOKEN")

// browserSignInLocked runs the Chrome sign-in through weblogin.History,
// protecting any existing working sessionjar and accessToken with
// Checkpoint/Rollback so a failed login never clobbers a live session.
// Caller must hold c.authMu.
func (c *Client) browserSignInLocked(ctx context.Context) error {
	if c.logins == nil || c.host == nil {
		return fmt.Errorf("%s: login browser is not configured", who)
	}
	if err := c.logins.Stuck(); err != nil {
		return err
	}
	if c.logins.Waiting() {
		return fmt.Errorf("%s: a recent login failed; keeping current session until retry window (%w)", who, weblogin.ErrWaiting)
	}

	var cp *sessionjar.Jar
	var checkpoint []byte
	if jar, ok := c.jar.(*sessionjar.Jar); ok {
		cp = jar
		checkpoint = cp.Checkpoint()
	}
	oldToken := c.currentToken()

	succeeded := false
	defer func() {
		if succeeded {
			return
		}
		if cp != nil && len(checkpoint) > 0 {
			_ = cp.Rollback(checkpoint)
		}
		c.seedToken(oldToken)
	}()

	if err := c.logins.Login(ctx, c.browserLoginFn); err != nil {
		if !errors.Is(err, weblogin.ErrWaiting) {
			c.cred.Refused(err.Error(), weblogin.IsRejection(err))
		}
		c.log.Warn("cyberbay: browser sign-in failed", "err", err)
		return err
	}

	if c.currentToken() == "" && c.hasAnyJarCookie() {
		if err := c.refreshTokenLocked(ctx); err != nil {
			return fmt.Errorf("%s: sign-in finished but session refresh failed: %w", who, err)
		}
	}

	ok, err := c.sessionCheck(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s: sign-in finished without a valid session", who)
	}

	succeeded = true
	c.setDirectStuck(nil)
	c.cred.SignedIn(nil)
	c.log.Info("cyberbay: browser sign-in succeeded")
	return nil
}

// browserLogin signs in on https://community.cyberbay.tech/signin/bounty-hunter
// via the shared login browser.
//
// CAPTCHA safety rule: HuntDeck NEVER attempts to solve, click through, or
// bypass reCAPTCHA or any anti-bot challenge. If an interactive challenge is
// visible, browserLogin stops and directs the user to Settings > Browser.
func (c *Client) browserLogin(ctx context.Context) error {
	startURL := strings.TrimSuffix(c.web.String(), "/") + "/signin/bounty-hunter"
	cc, loginID := splitLoginID(c.account.Email)

	f := weblogin.Flow{
		Who:      who,
		Start:    startURL,
		Step:     loginStepJS,
		StepWait: 90 * time.Second,
		Timeout:  4 * time.Minute,
		Sites:    []*url.URL{c.baseOrigin, c.web},
		Refused: func(msg, after string) error {
			low := strings.ToLower(msg)
			if strings.Contains(low, "captcha") || strings.Contains(low, "recaptcha") {
				return fmt.Errorf("%s: %s; open Settings > Browser to complete sign-in, or set CYBERBAY_TOKEN", who, msg)
			}
			return &weblogin.Rejection{Who: who, Msg: msg + " (after " + cmp.Or(after, "the start") + ")"}
		},
		Acts: map[string]weblogin.Act{
			"login": {
				Sends: "the login credentials",
				Do: func(ctx context.Context, p weblogin.Page) error {
					if err := p.Settle(ctx, 1000*time.Millisecond); err != nil {
						return err
					}
					if err := checkVisibleRecaptcha(ctx, p); err != nil {
						return err
					}
					if cc != "" {
						_ = selectCountryCode(ctx, p, cc)
					}
					if err := fillFirstVisible(ctx, p, loginIDSelectors, loginID); err != nil {
						return err
					}
					if err := p.Fill(ctx, "input[type=password]", c.account.Password); err != nil {
						return err
					}
					if err := checkVisibleRecaptcha(ctx, p); err != nil {
						return err
					}
					return clickSubmit(ctx, p)
				},
			},
			"totp": {
				Sends: "the 2FA code",
				Do: func(ctx context.Context, p weblogin.Page) error {
					code, err := c.account.Code(ctx)
					if err != nil {
						return err
					}
					if err := fillFirstVisible(ctx, p, otpSelectors, code); err != nil {
						return err
					}
					return clickSubmit(ctx, p)
				},
			},
			"captcha": {
				Repeatable: true,
				Do: func(context.Context, weblogin.Page) error {
					return errRecaptchaChallenge
				},
			},
		},
		Take: func(ctx context.Context, p weblogin.Page) error {
			_ = p.Settle(ctx, 800*time.Millisecond)
			var tok string
			_ = p.Eval(ctx, `(() => {
				for (const s of [window.localStorage, window.sessionStorage]) {
					if (!s) continue;
					for (const k of ['accessToken', 'access_token', 'token']) {
						const v = s.getItem(k);
						if (v && v !== 'null' && v !== 'undefined' && v.trim().length >= 20) {
							return v.trim();
						}
					}
				}
				return '';
			})()`, &tok)
			if tok = normalizeAccessToken(tok); tok != "" {
				c.seedToken(tok)
			}
			return nil
		},
	}

	return f.Run(ctx, c.host, Name, c.jar)
}

var (
	loginIDSelectors = []string{
		`input[name="loginId"]`,
		`input[name="email"]`,
		`input[type="email"]`,
		`input[name="phone"]`,
		`input[type="tel"]`,
		`input[name="username"]`,
		`input[type="text"]`,
	}
	otpSelectors = []string{
		`input[name="otp"]`,
		`input[name="code"]`,
		`input[autocomplete="one-time-code"]`,
		`input[maxlength="6"]`,
	}
)

func fillFirstVisible(ctx context.Context, p weblogin.Page, selectors []string, value string) error {
	q, _ := json.Marshal(selectors)
	var chosen string
	if err := p.Eval(ctx, `(() => {
		const sels = `+string(q)+`;
		const shown = e => !!e && e.getClientRects().length > 0 && getComputedStyle(e).display !== 'none' && getComputedStyle(e).visibility !== 'hidden';
		for (const s of sels) {
			if (shown(document.querySelector(s))) return s;
		}
		return '';
	})()`, &chosen); err != nil {
		return err
	}
	if chosen == "" {
		return fmt.Errorf("no visible input found among %v", selectors)
	}
	return p.Fill(ctx, chosen, value)
}

func selectCountryCode(ctx context.Context, p weblogin.Page, cc string) error {
	q, _ := json.Marshal(cc)
	return p.Eval(ctx, `(() => {
		const cc = `+string(q)+`;
		const sel = document.querySelector('select[name*="country" i], select[name*="code" i]');
		if (!sel) return false;
		for (const opt of sel.options) {
			const v = (opt.value || '').replace(/^\+/, '');
			const t = (opt.text || '');
			if (v === cc || t.includes('+' + cc)) {
				sel.value = opt.value;
				sel.dispatchEvent(new Event('change', { bubbles: true }));
				return true;
			}
		}
		return false;
	})()`, nil)
}

func clickSubmit(ctx context.Context, p weblogin.Page) error {
	var sel string
	_ = p.Eval(ctx, `(() => {
		const shown = e => !!e && e.getClientRects().length > 0 && !e.disabled;
		const btn = ['button[type="submit"]', 'input[type="submit"]', 'form button'].map(s => document.querySelector(s)).find(shown);
		if (!btn) return '';
		btn.setAttribute('data-huntdeck-cb-submit', '1');
		return '[data-huntdeck-cb-submit="1"]';
	})()`, &sel)
	if sel != "" {
		return p.Click(ctx, sel)
	}
	return p.Press(ctx)
}

func checkVisibleRecaptcha(ctx context.Context, p weblogin.Page) error {
	var challengeVisible bool
	err := p.Eval(ctx, `(() => {
		const shown = e => {
			if (!e || e.getClientRects().length === 0) return false;
			const st = getComputedStyle(e);
			if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
			const r = e.getBoundingClientRect();
			return r.width > 0 && r.height > 0;
		};
		return [...document.querySelectorAll('iframe[src*="recaptcha/api2/bframe"], iframe[src*="turnstile"], iframe[src*="hcaptcha"]')].some(shown);
	})()`, &challengeVisible)
	if err != nil {
		return err
	}
	if challengeVisible {
		return errRecaptchaChallenge
	}
	return nil
}

const loginStepJS = `(() => {
	if (location.protocol === 'chrome-error:') return 'neterror';
	const shown = e => {
		if (!e || e.getClientRects().length === 0) return false;
		const st = getComputedStyle(e);
		if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
		const r = e.getBoundingClientRect();
		return r.width > 0 && r.height > 0;
	};
	const vis = s => shown(document.querySelector(s));
	const bframe = [...document.querySelectorAll('iframe[src*="recaptcha/api2/bframe"], iframe[src*="turnstile"], iframe[src*="hcaptcha"]')].some(shown);
	if (bframe) return 'captcha';

	const path = (location.pathname || '').toLowerCase();
	if (path && !path.startsWith('/signin') && !path.startsWith('/login')) {
		return 'in';
	}

	const errEl = [...document.querySelectorAll('[role=alert], .ant-message-error, .ant-alert-error, .error-message, .text-red-500, .text-danger, .toast-error')]
		.filter(shown)
		.map(e => (e.innerText || '').trim())
		.find(t => t.length > 0);

	if (vis('input[name="otp"], input[name="code"], input[autocomplete="one-time-code"], input[maxlength="6"]')) {
		return errEl ? 'error:' + errEl : 'totp';
	}
	if (vis('input[type="password"]')) {
		return errEl ? 'error:' + errEl : 'login';
	}
	if (errEl) return 'error:' + errEl;
	return '';
})()`
