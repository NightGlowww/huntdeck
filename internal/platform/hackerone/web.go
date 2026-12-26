package hackerone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// The website (hackerone.com) has what the Hacker API doesn't: stats for
// private programs and the invitations waiting to be accepted. Both come
// from its GraphQL endpoint with a signed-in session (verified live
// 2026-11-09):
//
//   - /users/sign_in sits behind Cloudflare's browser check, so logging in
//     runs in Chrome (package browser), windowed on a virtual display: the
//     email and password with "Remember me" ticked, then a TOTP code.
//   - The session is one cookie, __Host-session, good for two weeks. With
//     it a plain HTTP client gets any page, whose <meta name="csrf-token">
//     goes with GraphQL requests as X-CSRF-Token (without it: 403).
//   - `me` is null in GraphQL answers once the session has lapsed.

const (
	defaultWebURL = "https://hackerone.com"
	// WebHome is the page the login browser's HackerOne tab opens at.
	WebHome       = defaultWebURL + csrfPage
	sessionCookie = "__Host-session"
	// csrfPage is a page read for its CSRF token.
	csrfPage = "/opportunities/all"
	// verifyEvery is how long a checked session is taken as live before
	// it's checked again (one page and one small query).
	verifyEvery = 24 * time.Hour
	// who starts the website login's errors.
	who = "hackerone: website login"
)

// ErrNoSession means logged-in data was asked for without H1_EMAIL and
// H1_PASSWORD.
var ErrNoSession = fmt.Errorf("hackerone: %w (H1_EMAIL, H1_PASSWORD)", platform.ErrNoWebLogin)

// webSession holds the website login. mu serialises logins and checks.
type webSession struct {
	mu      sync.Mutex
	account *weblogin.Account
	host    *weblogin.Host // the shared login browser
	history *weblogin.History
	jar     http.CookieJar
	http    *httpclient.Client // with jar; the website only
	base    *url.URL
	login   func(ctx context.Context) error
	now     func() time.Time

	csrf       string    // the session's CSRF token, "" until read
	verifiedAt time.Time // when the session was last seen signed in
	cred       platform.CredentialState
}

// rejected is HackerOne refusing the login; it sticks until a restart.
func rejected(msg string) error { return &weblogin.Rejection{Who: who, Msg: msg} }

func (c *Client) loggedIn() bool { return c.web != nil }

// NextSessionCheck uses the saved website cookie rather than the API token.
func (c *Client) NextSessionCheck() time.Time {
	if c.web == nil {
		return time.Time{}
	}
	return weblogin.CookieCheckAt(c.web.jar, c.web.base.Hostname(), sessionCookie)
}

// hasCookie reports whether the jar holds a session cookie.
func (s *webSession) hasCookie() bool {
	for _, ck := range s.jar.Cookies(s.base) {
		if ck.Name == sessionCookie && ck.Value != "" {
			return true
		}
	}
	return false
}

// ensureSession makes sure there is a live website session with its CSRF
// token: the one checked within verifyEvery, else the jar's if it's still
// signed in, else a browser login. force checks again even so, after the
// website refused a request.
func (c *Client) ensureSession(ctx context.Context, force bool) error {
	s := c.web
	if s == nil {
		return ErrNoSession
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.history.Stuck(); err != nil {
		return err
	}
	if !force && s.csrf != "" && s.hasCookie() && s.now().Sub(s.verifiedAt) < verifyEvery {
		return nil
	}
	s.csrf = ""
	if s.hasCookie() {
		ok, err := c.checkSession(ctx)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}
	if err := s.history.Login(ctx, s.login); err != nil {
		if !errors.Is(err, weblogin.ErrWaiting) {
			s.cred.Refused(err.Error(), weblogin.IsRejection(err))
		}
		return err
	}
	ok, err := c.checkSession(ctx)
	if err == nil && !ok {
		err = errors.New(who + ": Chrome signed in, but the session it left isn't")
	}
	return err
}

var csrfMeta = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)

// checkSession reads a page for the CSRF token and asks who is signed in;
// ok is false if no one is (the session lapsed). The caller holds mu.
func (c *Client) checkSession(ctx context.Context) (ok bool, err error) {
	s := c.web
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base.String()+csrfPage, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Accept", "text/html")
	res, err := s.http.Do(ctx, req)
	if err != nil {
		return false, fmt.Errorf("hackerone: website session: %w", err)
	}
	m := csrfMeta.FindSubmatch(res.Body)
	if res.StatusCode != http.StatusOK || m == nil {
		return false, fmt.Errorf("hackerone: website session: HTTP %d, no CSRF token on the page", res.StatusCode)
	}
	s.csrf = html.UnescapeString(string(m[1]))
	var me struct {
		Me *struct {
			ID string `json:"id"`
		} `json:"me"`
	}
	status, err := c.gql(ctx, true, `query { me { id } }`, nil, 0, &me)
	if err != nil && status != http.StatusForbidden {
		return false, fmt.Errorf("hackerone: website session: %w", err)
	}
	if me.Me == nil {
		s.csrf = ""
		return false, nil
	}
	s.verifiedAt = s.now()
	s.cred.Accepted()
	return true, nil
}

// webGraphQL runs a query with the website session, renewing it once if
// the website refuses it (403) or answers as if no one were signed in
// (signedIn reports which, for queries that ask for `me`).
func (c *Client) webGraphQL(ctx context.Context, query string, vars map[string]any, into any, signedIn func() bool) error {
	for attempt := 0; ; attempt++ {
		if err := c.ensureSession(ctx, attempt > 0); err != nil {
			return err
		}
		status, err := c.gql(ctx, true, query, vars, 0, into)
		if attempt == 0 && (status == http.StatusForbidden || (err == nil && signedIn != nil && !signedIn())) {
			continue
		}
		return err
	}
}

// gql posts one query, paced by statsLimiter: with the website session
// and its CSRF token if web, else anonymously. Errors about one of the
// aliases t0..t(aliases-1) only mean that program is missing; any other
// error fails the query. It returns the HTTP status.
func (c *Client) gql(ctx context.Context, web bool, query string, vars map[string]any, aliases int, into any) (int, error) {
	if err := c.statsLimiter.Wait(ctx); err != nil {
		return 0, err
	}
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return 0, err
	}
	u, client := c.graphQL, c.http
	if web {
		u, client = c.web.base.String()+"/graphql", c.web.http
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	// Never the API token: it isn't valid here.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if web {
		req.Header.Set("X-CSRF-Token", c.web.csrf)
	}
	res, err := client.Do(ctx, req)
	if err != nil {
		return 0, err
	}
	if res.StatusCode != http.StatusOK {
		return res.StatusCode, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Errors []graphQLError  `json:"errors"`
	}
	if err := json.Unmarshal(res.Body, &resp); err != nil {
		return res.StatusCode, fmt.Errorf("decode response: %w", err)
	}
	for _, e := range resp.Errors {
		if len(e.Path) == 0 || !isAlias(e.Path[0], aliases) {
			return res.StatusCode, fmt.Errorf("graphql: %s", e.Message)
		}
	}
	if len(resp.Data) == 0 || string(resp.Data) == "null" {
		return res.StatusCode, errors.New("graphql: response has no data")
	}
	if err := json.Unmarshal(resp.Data, into); err != nil {
		return res.StatusCode, fmt.Errorf("decode data: %w", err)
	}
	return res.StatusCode, nil
}

// browserLogin signs in with Chrome, windowed, as a person would: past
// Cloudflare's check, the email and password with "Remember me" ticked,
// then a TOTP code.
func (c *Client) browserLogin(ctx context.Context) error {
	s := c.web
	f := weblogin.Flow{
		Who:   who,
		Start: s.base.String() + "/users/sign_in",
		// "check" is Cloudflare's, waited out; "login" the email and
		// password; "error:" and the form's message.
		Step: `(() => {
			if (location.protocol === 'chrome-error:') return 'neterror';
			if (document.title.includes('Just a moment')) return 'check';
			if (!location.pathname.startsWith('/users/')) return 'in';
			const shown = ` + hackerOneShownJS + `;
			const qAll = ` + hackerOneQueryAllDeepJS + `;
			const err = qAll(document, 'form .error, form [role=alert], [role=alert], .flash-messages, .flash-alert, .alert-danger, .flash-error, .daisy-helper-text--error, .spec-error-message, [data-testid*="error-message"]')
				.filter(shown)
				.map(e => e.innerText.trim()).filter(Boolean)[0];
			const totp = ` + findHackerOneTOTPInputsJS + `();
			if (totp.els.length > 0) return err ? 'error:' + err : '2fa';
			if (` + findHackerOne2FASwitchJS + `()) return err ? 'error:' + err : '2fa-method';
			if (qAll(document, '#sign_in_password').some(shown)) return err ? 'error:' + err : 'login';
			if (` + isHackerOneSecurityKeyPromptJS + `()) return err ? 'error:' + err : '2fa-security-key';
			return '';
		})()`,
		Pass:     []string{"check"},
		StepWait: 90 * time.Second,
		Timeout:  4 * time.Minute,
		Sites:    []*url.URL{s.base},
		Refused: func(msg, after string) error {
			if after == "" { // nothing sent yet: the page itself is unwell
				return fmt.Errorf("%s: the sign-in page shows %q", who, msg)
			}
			return rejected(msg + " (after " + after + ")")
		},
		Acts: map[string]weblogin.Act{
			"login": {Sends: "the password", Do: func(ctx context.Context, p weblogin.Page) error {
				if err := p.Settle(ctx, 2*time.Second); err != nil {
					return err
				}
				if err := p.Fill(ctx, "#sign_in_email", s.account.Email); err != nil {
					return err
				}
				if err := s.account.FillPassword(ctx, p, "#sign_in_password"); err != nil {
					return err
				}
				p.Tick(ctx, "#user_remember_me")
				p.Remember(ctx)

				return clickHackerOneSubmit(ctx, p, "#sign_in_password")
			}},
			"2fa-method": {Repeatable: true, Do: func(ctx context.Context, p weblogin.Page) error {
				if err := p.Settle(ctx, 500*time.Millisecond); err != nil {
					return err
				}
				for range 2 {
					var picked struct {
						Marked bool `json:"marked"`
						InDoc  bool `json:"inDoc"`
					}
					_ = p.Eval(ctx, `(() => {
						const qAll = `+hackerOneQueryAllDeepJS+`;
						for (const old of qAll(document, '[data-huntdeck-h1-2fa-switch]')) old.removeAttribute('data-huntdeck-h1-2fa-switch');
						const btn = `+findHackerOne2FASwitchJS+`();
						if (!btn) return { marked: false, inDoc: false };
						btn.setAttribute('data-huntdeck-h1-2fa-switch', '1');
						btn.setAttribute('data-huntdeck-h1-2fa-clicked', '1');
						return { marked: true, inDoc: btn.getRootNode() === document };
					})()`, &picked)
					if !picked.Marked {
						break
					}
					if picked.InDoc {
						if err := p.Click(ctx, `[data-huntdeck-h1-2fa-switch="1"]`); err != nil {
							return err
						}
					} else if err := p.Eval(ctx, `(() => {
						const btn = `+hackerOneQueryAllDeepJS+`(document, '[data-huntdeck-h1-2fa-switch="1"]')[0];
						if (!btn) return false;
						btn.scrollIntoView({ block: 'center' });
						btn.click();
						return true;
					})()`, nil); err != nil {
						return err
					}
					if err := p.Settle(ctx, 800*time.Millisecond); err != nil {
						return err
					}
					var hasTOTP bool
					_ = p.Eval(ctx, findHackerOneTOTPInputsJS+`().els.length > 0`, &hasTOTP)
					if hasTOTP {
						return nil
					}
				}
				return nil
			}},
			"2fa-security-key": {Repeatable: true, Do: func(ctx context.Context, p weblogin.Page) error {
				if err := p.Settle(ctx, 1500*time.Millisecond); err != nil {
					return err
				}
				var ready bool
				if err := p.Eval(ctx, findHackerOneTOTPInputsJS+`().els.length > 0 || !!`+findHackerOne2FASwitchJS+`()`, &ready); err != nil {
					return err
				}
				if ready {
					return nil
				}
				return rejected("account asks for a security key (WebAuthn); sign in via Settings > Browser or enable an authenticator app (H1_TOTP_SECRET)")
			}},
			"2fa": {Sends: "the 2FA code", Do: func(ctx context.Context, p weblogin.Page) error {
				if err := p.Settle(ctx, 500*time.Millisecond); err != nil {
					return err
				}
				var target struct {
					Mode  string `json:"mode"`
					Count int    `json:"count"`
					InDoc bool   `json:"inDoc"`
				}
				if err := p.Eval(ctx, `(() => {
					const qAll = `+hackerOneQueryAllDeepJS+`;
					for (const old of qAll(document, '[data-huntdeck-h1-totp]')) old.removeAttribute('data-huntdeck-h1-totp');
					const res = `+findHackerOneTOTPInputsJS+`();
					res.els.forEach((el, i) => el.setAttribute('data-huntdeck-h1-totp', String(i)));
					return { mode: res.mode, count: res.els.length, inDoc: res.els.every(e => e.getRootNode() === document) };
				})()`, &target); err != nil {
					return err
				}
				if target.Count == 0 {
					return errors.New("no visible 2FA code input found")
				}
				code, err := s.account.Code(ctx)
				if err != nil {
					return err
				}
				p.Remember(ctx)
				fillShadow := func(sel, val string) error {
					var ok bool
					sq, _ := json.Marshal(sel)
					vq, _ := json.Marshal(val)
					err := p.Eval(ctx, `(() => {
						const el = `+hackerOneQueryAllDeepJS+`(document, `+string(sq)+`)[0];
						if (!el) return false;
						el.focus();
						const proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement && window.HTMLTextAreaElement.prototype : window.HTMLInputElement && window.HTMLInputElement.prototype;
						const desc = proto && Object.getOwnPropertyDescriptor(proto, 'value');
						if (desc && typeof desc.set === 'function') desc.set.call(el, `+string(vq)+`);
						else el.value = `+string(vq)+`;
						el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
						el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
						return el.value === `+string(vq)+`;
					})()`, &ok)
					if err != nil {
						return err
					}
					if !ok {
						return fmt.Errorf("shadow input %s did not hold value", sel)
					}
					return nil
				}
				if target.Mode == "split" {
					for i := 0; i < target.Count && i < len(code); i++ {
						sel := fmt.Sprintf(`[data-huntdeck-h1-totp=%q]`, strconv.Itoa(i))
						if target.InDoc {
							err = p.Fill(ctx, sel, code[i:i+1])
						} else {
							err = fillShadow(sel, code[i:i+1])
						}
						if err != nil {
							return err
						}
					}
					_ = p.Settle(ctx, 500*time.Millisecond)
					return clickHackerOneSubmit(ctx, p, `[data-huntdeck-h1-totp="0"]`)
				}
				if target.InDoc {
					err = p.Fill(ctx, `[data-huntdeck-h1-totp="0"]`, code)
				} else {
					err = fillShadow(`[data-huntdeck-h1-totp="0"]`, code)
				}
				if err != nil {
					return err
				}
				_ = p.Settle(ctx, 300*time.Millisecond)
				return clickHackerOneSubmit(ctx, p, `[data-huntdeck-h1-totp="0"]`)
			}},
		},
	}
	return f.Run(ctx, s.host, Name, s.jar)
}

const hackerOneShownJS = `((e) => !!e && getComputedStyle(e).display !== 'none' && getComputedStyle(e).visibility !== 'hidden' && (e.offsetParent !== null || e.getClientRects().length > 0) && !e.classList.contains('sr-only') && e.getAttribute('aria-hidden') !== 'true')`

const hackerOneQueryAllDeepJS = `((root, sel) => {
	const out = [];
	const walk = r => {
		if (!r || !r.querySelectorAll) return;
		out.push(...r.querySelectorAll(sel));
		for (const el of r.querySelectorAll('*')) {
			if (el.shadowRoot) walk(el.shadowRoot);
		}
	};
	walk(root);
	return out;
})`

const isHackerOne2FAPageJS = `(() => /two[- ]factor|2fa|authenticator|verification code/i.test((document.title || '') + ' ' + ` + hackerOneQueryAllDeepJS + `(document, 'h1, h2, h3, [role="heading"]').filter(` + hackerOneShownJS + `).map(e => e.innerText || '').join(' ')))`

const findHackerOneTOTPInputsJS = `(() => {
	const shown = ` + hackerOneShownJS + `;
	const qAll = ` + hackerOneQueryAllDeepJS + `;
	const okInput = e => shown(e) && !e.disabled && !e.readOnly && !['hidden', 'checkbox', 'radio', 'submit', 'button', 'email', 'password', 'file'].includes((e.type || '').toLowerCase());
	// The authenticator form sometimes masks the code and offers a
	// security key underneath. A login or recovery password is not a code.
	if (` + isHackerOne2FAPageJS + `() && !qAll(document, '#sign_in_password').some(shown)) {
		const fields = qAll(document, 'input').filter(e => {
			if (!shown(e) || e.disabled || e.readOnly || !['password','text','number','tel'].includes(e.type)) return false;
			const label = [...(e.labels || [])].map(l => l.innerText).join(' ') + ' ' + (e.getAttribute('aria-label') || '');
			const hint = [e.name, e.id, e.placeholder, e.autocomplete, label].join(' ');
			if (/password|recovery|backup|search|email/i.test(hint)) return false;
			const app = /authenticator (code|app)/i;
			if (app.test(label)) return true;
			const form = e.closest('form');
			return !!form && app.test(form.innerText) && (e.maxLength === 6 || /otp|one-time-code|code/i.test(hint));
		});
		if (fields.length === 1 && fields[0].maxLength !== 1) return {mode: 'single', els: fields};
	}
	const explicit = qAll(document, '#sign_in_totp_code, #user_totp_code, #totp_code, #user_otp_attempt, #otp_attempt, #otp_code, #verification_code, input[name*="totp" i], input[name*="otp" i], input[id*="totp" i], input[id*="otp" i], input[autocomplete="one-time-code"], input[data-testid*="totp" i], input[data-testid*="otp" i], input[data-testid*="2fa" i]').filter(okInput);
	if (explicit.length > 0) {
		const singles = explicit.filter(e => e.maxLength === 1);
		if (singles.length >= 4) return { mode: 'split', els: singles.slice(0, 6) };
		const single = explicit.find(e => e.maxLength !== 1);
		if (single) return { mode: 'single', els: [single] };
	}
	if (` + isHackerOne2FAPageJS + `() && !qAll(document, '#sign_in_password').some(shown)) {
		const boxes = qAll(document, 'input').filter(e => okInput(e) && ['', 'text', 'tel', 'number'].includes((e.type || '').toLowerCase()) && !/email|user(name)?|password|search/i.test([e.name, e.id, e.autocomplete, e.placeholder, e.getAttribute('aria-label')].filter(Boolean).join(' ')));
		const split = boxes.filter(e => e.maxLength === 1);
		if (split.length >= 4) return { mode: 'split', els: split.slice(0, 6) };
		if (boxes.length > 0) {
			const rank = e => (e.inputMode === 'numeric' ? 2 : 0) + (e.maxLength === 6 ? 2 : 0) + (/\d/.test(e.pattern || '') ? 1 : 0) + (/code|000|digit/i.test(e.placeholder || '') ? 1 : 0);
			boxes.sort((a, b) => rank(b) - rank(a));
			return { mode: 'single', els: [boxes[0]] };
		}
	}
	return { mode: '', els: [] };
})`

const findHackerOne2FASwitchJS = `(() => {
	const shown = ` + hackerOneShownJS + `;
	const qAll = ` + hackerOneQueryAllDeepJS + `;
	if (!` + isHackerOne2FAPageJS + `() || ` + findHackerOneTOTPInputsJS + `().els.length > 0) return null;
	const candidates = qAll(document, 'button, a[href], a, [role=button], [role=tab]').filter(e => shown(e) && !e.disabled && e.getAttribute('aria-disabled') !== 'true' && e.getAttribute('data-huntdeck-h1-2fa-clicked') !== '1');
	const label = e => [e.innerText, e.getAttribute('aria-label'), e.title, e.getAttribute('data-testid')].filter(Boolean).join(' ');
	const p1 = candidates.find(e => /use authenticator|authenticator app|totp|one[- ]time|6[- ]digit|verification code/i.test(label(e)) && !/backup|recovery|sms|help|learn more|setup|enroll|remove|disable/i.test(label(e)));
	if (p1) return p1;
	return candidates.find(e => /try another|another way|another method|other way|different method|more options|choose another|other options|switch method/i.test(label(e)) && !/backup|recovery|help|learn more|cancel|back to|sign out|log out/i.test(label(e))) || null;
})`

const isHackerOneSecurityKeyPromptJS = `(() => {
	const shown = ` + hackerOneShownJS + `;
	const qAll = ` + hackerOneQueryAllDeepJS + `;
	if (!` + isHackerOne2FAPageJS + `()) return false;
	if (qAll(document, '#sign_in_password').some(shown)) return false;
	if (` + findHackerOneTOTPInputsJS + `().els.length > 0) return false;
	if (` + findHackerOne2FASwitchJS + `()) return false;
	const text = qAll(document, 'h1, h2, h3, h4, [role="heading"], button, a[href], a, [role=button], input[type=button], input[type=submit], p, span, div, label')
		.filter(shown)
		.map(e => [e.innerText, e.value, e.getAttribute('aria-label'), e.title].filter(Boolean).join(' '))
		.join(' ');
	return /use security key|security key|passkey|hardware key|webauthn/i.test(text);
})`

const findHackerOneSubmitJS = `((fieldSel) => {
	const qAll = ` + hackerOneQueryAllDeepJS + `;
	const field = qAll(document, fieldSel)[0];
	const scope = (field && field.closest('form')) || (field && field.getRootNode()) || document;
	const shown = ` + hackerOneShownJS + `;
	const ok = e => shown(e) && !e.disabled && e.getAttribute('aria-disabled') !== 'true';
	const pick = root => {
		const explicit = qAll(root, 'button[type=submit], input[type=submit], input[name=commit], button[name=commit], [data-testid="sign-in-button"]').find(ok);
		if (explicit) return explicit;
		const implicit = qAll(root, 'button').find(e => ok(e) && e.type === 'submit' && !/oauth|google|github|gitlab|apple|saml|sso|show|hide|toggle|password|visibility/i.test((e.getAttribute('aria-label') || '') + ' ' + (e.title || '') + ' ' + (e.innerText || '')));
		if (implicit) return implicit;
		return qAll(root, 'button').find(e => ok(e) && /^(sign in|log in|verify|continue|submit|confirm|next)$/i.test((e.innerText || '').trim())) || null;
	};
	return pick(scope) || (scope !== document ? pick(document) : null);
})`

// clickHackerOneSubmit submits HackerOne's form by clicking its enabled submit
// control (the Remember-me tick before it can move focus off the input, leaving
// Enter ignored). It returns nil if an auto-submit already left /users/, or falls
// back to refocusing fieldSel and pressing Enter when no enabled submit is found.
func clickHackerOneSubmit(ctx context.Context, p weblogin.Page, fieldSel string) error {
	var leftSignIn bool
	_ = p.Eval(ctx, `!location.pathname.startsWith('/users/')`, &leftSignIn)
	if leftSignIn {
		return nil
	}
	q, _ := json.Marshal(fieldSel)
	_, _ = p.WaitFor(ctx, `(!location.pathname.startsWith('/users/') || `+findHackerOneSubmitJS+`(`+string(q)+`)) ? 'ready' : ''`, 6*time.Second)
	_ = p.Eval(ctx, `!location.pathname.startsWith('/users/')`, &leftSignIn)
	if leftSignIn {
		return nil
	}
	var submit struct {
		Marked bool `json:"marked"`
		InDoc  bool `json:"inDoc"`
	}
	_ = p.Eval(ctx, `(() => {
		const qAll = `+hackerOneQueryAllDeepJS+`;
		for (const old of qAll(document, '[data-huntdeck-h1-submit]')) old.removeAttribute('data-huntdeck-h1-submit');
		const btn = `+findHackerOneSubmitJS+`(`+string(q)+`);
		if (!btn) return { marked: false, inDoc: false };
		btn.setAttribute('data-huntdeck-h1-submit', '1');
		return { marked: true, inDoc: btn.getRootNode() === document };
	})()`, &submit)
	if submit.Marked {
		if submit.InDoc {
			return p.Click(ctx, `[data-huntdeck-h1-submit="1"]`)
		}
		return p.Eval(ctx, `(() => {
			const btn = `+hackerOneQueryAllDeepJS+`(document, '[data-huntdeck-h1-submit="1"]')[0];
			if (!btn) return false;
			btn.scrollIntoView({ block: 'center' });
			btn.click();
			return true;
		})()`, nil)
	}
	_ = p.Eval(ctx, `!location.pathname.startsWith('/users/')`, &leftSignIn)
	if leftSignIn {
		return nil
	}
	_ = p.Focus(ctx, fieldSel)
	return p.Press(ctx)
}
