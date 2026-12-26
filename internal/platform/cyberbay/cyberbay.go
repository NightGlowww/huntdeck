// Package cyberbay implements platform.Platform and optional interfaces for
// CyberBay (https://api.cyberbay.tech / https://community.cyberbay.tech).
//
// CyberBay serves its API under /userservice/*, /bountyservice/*, and
// /rewardservice/* on https://api.cyberbay.tech, authenticating researcher API
// requests with the raw access token in the Authorization header (without a
// "Bearer " prefix) and renewing expired tokens via POST /userservice/refresh
// using cookies stored in the shared cookie jar.
//
// Request budget per full poll: paginated bounty listings (limit=15, public +
// invited), one detail call (+ optional instruction call) per changed/new
// program, and optional researcher stats, program stats, and own-report sync.
// Rate-limited and retried for safe GETs via internal/httpclient; action POSTs
// use a separate client with MaxAttempts=1.
//
// Privacy and security: credentials, tokens, cookies, Authorization headers,
// and un-opted report write-ups are never logged or stored outside the jar.
package cyberbay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/sessionjar"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

// Name is the platform identifier stored in the database.
const Name = "cyberbay"

// WebHome is the signed-in dashboard opened by the shared login browser.
const WebHome = "https://community.cyberbay.tech/bounty/list"

const (
	defaultBaseURL     = "https://api.cyberbay.tech"
	defaultWebURL      = "https://community.cyberbay.tech"
	defaultRate        = 1.5
	defaultConcurrency = 2
	tokenCookie        = "cyberbay_token"
	pageLimit          = 15
	scopePageLimit     = 250
	maxPages           = 200
	sessionVerifyTTL   = 10 * time.Minute
)

// ErrSessionExpired means CyberBay no longer accepts the token or session and
// HuntDeck cannot renew it automatically.
var ErrSessionExpired = errors.New("cyberbay: session expired or invalid; set a fresh CB_TOKEN or sign in via Settings > Browser")

var errNotFound = errors.New("cyberbay: resource not found")

// Compile-time interface assertions.
var (
	_ platform.Platform               = (*Client)(nil)
	_ platform.ScopeDetailFetcher     = (*Client)(nil)
	_ platform.InviteLister           = (*Client)(nil)
	_ platform.InviteAccepter         = (*Client)(nil)
	_ platform.TermsAccepter          = (*Client)(nil)
	_ platform.StatsFetcher           = (*Client)(nil)
	_ platform.ResearcherStatsFetcher = (*Client)(nil)
	_ platform.ReportFetcher          = (*Client)(nil)
	_ platform.KeepAliver             = (*Client)(nil)
	_ platform.WebLoginTrigger        = (*Client)(nil)
	_ platform.CredentialReporter     = (*Client)(nil)
	_ platform.AccountNamer           = (*Client)(nil)
)

// Options configures a CyberBay Client.
type Options struct {
	LoginSources weblogin.Sources // optional live password and code providers

	BaseURL     string // default "https://api.cyberbay.tech"
	WebURL      string // default "https://community.cyberbay.tech"
	Email       string // email or "+<cc>-<num>" phone login
	Password    string
	TOTPSecret  string  // optional base32 TOTP secret for 2FA
	Token       string  // raw accessToken, "Bearer <tok>", or "Cookie: ..." / cookie string
	Rate        float64 // default 1.5 req/s
	Concurrency int     // default 2
	ProxyURL    string
	Jar         http.CookieJar // *sessionjar.Jar for persistence + Checkpoint/Rollback
	LoginState  string         // path to sessions/cyberbay-login.json
	WebHost     *weblogin.Host
	Log         *slog.Logger
	Now         func() time.Time // tests only
}

// Client talks to CyberBay. It is safe for concurrent use.
type Client struct {
	http   *httpclient.Client // retries network/5xx/429 for safe GETs
	action *httpclient.Client // MaxAttempts: 1 for state-changing POSTs
	jar    http.CookieJar

	base       *url.URL
	baseOrigin *url.URL
	web        *url.URL
	defAPI     *url.URL
	defWeb     *url.URL

	email       string
	password    string
	totpSecret  string
	hasToken    bool
	concurrency int
	log         *slog.Logger

	host    *weblogin.Host
	account *weblogin.Account
	logins  *weblogin.History

	// Test hooks.
	now            func() time.Time
	browserLoginFn func(context.Context) error

	authMu sync.Mutex
	cred   platform.CredentialState

	stateMu           sync.RWMutex
	accessToken       string
	tokenExpiresAt    time.Time
	tokenExpired      bool
	sessionVerifiedAt time.Time
	directStuck       error
	accountUserID     string
	accountEmail      string

	metaMu sync.Mutex
	meta   map[string]bountyMeta // bountyId -> cached listing/detail metadata
}

type bountyMeta struct {
	BountyID         string
	Description      string
	Type             int
	Status           string
	Currency         string
	Amount           amountJSON
	Ceiling          float64
	PublicOpenAt8601 string
	OpeningFrom8601  string
	OpeningTo8601    string
	UpdatedAt8601    string
	SitesCount       int
	Enrolled         bool
	Entry            string
	CriteriaEnroll   criteriaEnrollJSON
	Corporate        corporateJSON
	HasReport        bool
	Report           reportSummaryJSON
}

// New builds a CyberBay Client.
func New(opts Options) (*Client, error) {
	email := strings.TrimSpace(opts.Email)
	if (email == "") != (opts.Password == "") {
		return nil, errors.New("cyberbay: email and password must be set together")
	}
	rate := opts.Rate
	if rate <= 0 {
		rate = defaultRate
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}

	c := &Client{
		email:       email,
		password:    opts.Password,
		totpSecret:  strings.TrimSpace(opts.TOTPSecret),
		concurrency: concurrency,
		log:         log,
		now:         opts.Now,
		meta:        map[string]bountyMeta{},
	}
	if c.now == nil {
		c.now = time.Now
	}
	c.browserLoginFn = c.browserLogin

	var err error
	for _, item := range []struct {
		dst  **url.URL
		val  string
		def  string
		name string
	}{
		{&c.base, opts.BaseURL, defaultBaseURL, "base"},
		{&c.web, opts.WebURL, defaultWebURL, "web"},
		{&c.defAPI, "", defaultBaseURL, "default API"},
		{&c.defWeb, "", defaultWebURL, "default web"},
	} {
		raw := strings.TrimSpace(item.val)
		if raw == "" {
			raw = item.def
		}
		if *item.dst, err = url.Parse(strings.TrimSuffix(raw, "/")); err != nil {
			return nil, fmt.Errorf("cyberbay: %s URL: %w", item.name, err)
		}
	}
	c.baseOrigin = &url.URL{Scheme: c.base.Scheme, Host: c.base.Host, Path: "/"}

	var proxyURL *url.URL
	if p := strings.TrimSpace(opts.ProxyURL); p != "" {
		if proxyURL, err = url.Parse(p); err != nil {
			return nil, fmt.Errorf("cyberbay: proxy URL: %w", err)
		}
	}

	if opts.Jar != nil {
		c.jar = opts.Jar
	} else if c.jar, err = cookiejar.New(nil); err != nil {
		return nil, err
	}

	if c.email != "" {
		c.host = opts.WebHost
		c.logins = weblogin.NewHistory(opts.LoginState)
		c.logins.Now = c.now
		c.account = &weblogin.Account{
			Sources:    opts.LoginSources,
			Who:        who,
			Email:      c.email,
			Password:   opts.Password,
			TOTPSecret: c.totpSecret,
			TOTPEnv:    "CB_TOTP_SECRET",
			Now:        c.now,
		}
	}

	if strings.TrimSpace(opts.Token) != "" {
		if err := c.applyTokenInput(opts.Token); err != nil {
			return nil, err
		}
		c.hasToken = true
	}

	ho := httpclient.Options{
		RatePerSecond: rate,
		Burst:         max(2, concurrency),
		Proxy:         proxyURL,
		Jar:           c.jar,
		RedirectHosts: []string{c.base.Host, c.web.Host},
	}
	c.http = httpclient.New(ho)

	ao := ho
	ao.MaxAttempts = 1
	c.action = httpclient.New(ao)
	return c, nil
}

// Name implements platform.Platform.
func (c *Client) Name() string { return Name }

// Account implements platform.AccountNamer.
func (c *Client) Account() string {
	c.stateMu.RLock()
	em := c.accountEmail
	uid := c.accountUserID
	c.stateMu.RUnlock()
	if em != "" {
		return strings.ToLower(strings.TrimSpace(em))
	}
	if c.email != "" {
		return strings.ToLower(strings.TrimSpace(c.email))
	}
	return strings.TrimSpace(uid)
}

// Stats implements platform.Platform.
func (c *Client) Stats() (requests, rateLimited int64) {
	r1, l1 := c.http.Stats()
	r2, l2 := c.action.Stats()
	return r1 + r2, l1 + l2
}

// Credentials implements platform.CredentialReporter.
func (c *Client) Credentials() []platform.Credential {
	if c.email != "" {
		return []platform.Credential{c.cred.Report("Website login")}
	}
	if c.hasToken || c.currentToken() != "" || c.hasRefreshCookie() {
		return []platform.Credential{c.cred.Report("API token")}
	}
	return nil
}

// NextSessionCheck matches the refresh window in isTokenExpiringSoon.
func (c *Client) NextSessionCheck() time.Time {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	if c.tokenExpiresAt.IsZero() {
		return time.Time{}
	}
	return c.tokenExpiresAt.Add(-30 * time.Second)
}

// KeepAlive implements platform.KeepAliver.
func (c *Client) KeepAlive(ctx context.Context) error {
	if !c.authenticated() || c.isTokenOnlyExpired() {
		return nil
	}
	c.clearSessionVerified()
	return c.ensureSession(ctx)
}

// SignInNow implements platform.WebLoginTrigger by clearing any login backoff or
// sticky rejection and running an immediate sign-in.
func (c *Client) SignInNow(ctx context.Context) error {
	if !c.canBrowserLogin() {
		return platform.ErrNoWebLogin
	}
	c.clearSessionVerified()
	c.authMu.Lock()
	defer c.authMu.Unlock()
	c.setDirectStuck(nil)
	if c.logins != nil {
		c.logins.Reset()
	}
	return c.browserSignInLocked(ctx)
}

func (c *Client) authenticated() bool {
	return c.hasToken || c.email != "" || c.currentToken() != "" || c.hasRefreshCookie()
}

func (c *Client) canBrowserLogin() bool {
	return c.email != "" && c.host != nil
}

// ensureSession guarantees usable authentication material before an
// authenticated API call.
func (c *Client) ensureSession(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.authenticated() {
		return platform.ErrNoWebLogin
	}

	c.authMu.Lock()
	defer c.authMu.Unlock()

	if c.sessionRecentlyVerified() && !c.isTokenExpiringSoon() {
		return nil
	}

	if tok := c.currentToken(); tok != "" {
		if c.isTokenExpiringSoon() && c.hasAnyJarCookie() {
			if err := c.refreshTokenLocked(ctx); err == nil {
				return nil
			}
		}
		ok, err := c.sessionCheck(ctx)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
	}

	if c.hasAnyJarCookie() {
		if err := c.refreshTokenLocked(ctx); err == nil {
			if ok, cerr := c.sessionCheck(ctx); cerr != nil {
				return cerr
			} else if ok {
				return nil
			}
		} else if !errors.Is(err, ErrSessionExpired) {
			return err
		}
	}

	return c.signInLocked(ctx)
}

// renewSession refreshes an expired token via /userservice/refresh or re-signs
// in when an authenticated API call gets HTTP 401.
func (c *Client) renewSession(ctx context.Context) error {
	c.clearSessionVerified()
	c.authMu.Lock()
	defer c.authMu.Unlock()

	if c.hasAnyJarCookie() {
		if err := c.refreshTokenLocked(ctx); err == nil {
			return nil
		} else if !errors.Is(err, ErrSessionExpired) {
			return err
		}
	}

	return c.signInLocked(ctx)
}

func (c *Client) signInLocked(ctx context.Context) error {
	if c.email != "" && c.password != "" {
		if stuck := c.getDirectStuck(); stuck != nil {
			return stuck
		}
		err := c.directSignInLocked(ctx)
		if err == nil {
			if ok, cerr := c.sessionCheck(ctx); cerr != nil {
				return cerr
			} else if !ok {
				return ErrSessionExpired
			}
			return nil
		}
		if errors.Is(err, errCaptchaRequired) {
			if c.canBrowserLogin() {
				return c.browserSignInLocked(ctx)
			}
			c.cred.Refused("CyberBay sign-in requires CAPTCHA/browser or CB_TOKEN", false)
			return err
		}
		return err
	}

	if c.canBrowserLogin() {
		return c.browserSignInLocked(ctx)
	}

	if c.email == "" {
		c.setTokenExpired(true)
	}
	c.cred.Refused("CyberBay session expired or invalid: set a fresh CB_TOKEN", true)
	return ErrSessionExpired
}

// applyTokenInput parses raw CB_TOKEN into an access token (stored in
// memory and persisted as synthetic cyberbay_token cookie) or cookie values
// seeded onto c.base and c.web in c.jar.
func (c *Client) applyTokenInput(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("cyberbay: CB_TOKEN is empty")
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "Bearer ") {
		tok := strings.TrimSpace(s[7:])
		if tok == "" {
			return errors.New("cyberbay: CB_TOKEN Bearer value is empty")
		}
		c.seedToken(tok)
		return nil
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "Cookie:") {
		cs, err := http.ParseCookie(strings.TrimSpace(s[7:]))
		if err != nil || len(cs) == 0 {
			return errors.New("cyberbay: CB_TOKEN Cookie value is invalid")
		}
		c.seedCookies(cs)
		return nil
	}
	if strings.Contains(s, ";") || looksLikeCookieAssignment(s) {
		if cs, err := http.ParseCookie(s); err == nil && len(cs) > 0 {
			c.seedCookies(cs)
			return nil
		}
	}
	c.seedToken(s)
	return nil
}

func looksLikeCookieAssignment(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 || eq >= len(s)-1 {
		return false
	}
	name := s[:eq]
	for i := 0; i < len(name); i++ {
		ch := name[i]
		valid := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-'
		if !valid {
			return false
		}
	}
	return true
}

func (c *Client) targetURLs() []*url.URL {
	candidates := []*url.URL{c.base, c.baseOrigin, c.web, c.defAPI, c.defWeb}
	seen := make(map[string]bool, len(candidates))
	out := make([]*url.URL, 0, len(candidates))
	for _, u := range candidates {
		if u == nil {
			continue
		}
		root := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/"}
		key := root.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, root)
	}
	return out
}

func (c *Client) seedCookies(cookies []*http.Cookie) {
	if c.jar == nil || len(cookies) == 0 {
		return
	}
	clones := make([]*http.Cookie, 0, len(cookies))
	var tokenVal string
	for _, ck := range cookies {
		if ck == nil || strings.TrimSpace(ck.Name) == "" {
			continue
		}
		if ck.Name == tokenCookie && strings.TrimSpace(ck.Value) != "" {
			tokenVal = strings.TrimSpace(ck.Value)
		}
		cp := *ck //nolint:gosec // client-side jar seed preserves attributes for http/https hosts
		cp.Domain = ""
		if cp.Path == "" {
			cp.Path = "/"
		}
		clones = append(clones, &cp)
	}
	if len(clones) > 0 {
		for _, u := range []*url.URL{c.base, c.baseOrigin, c.web} {
			if u != nil {
				c.jar.SetCookies(&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/"}, clones)
			}
		}
		c.setTokenExpired(false)
	}
	if tokenVal != "" {
		c.setToken(tokenVal)
	}
}

func (c *Client) seedToken(tok string) {
	tok = normalizeAccessToken(tok)
	c.setToken(tok)
	if c.jar == nil {
		return
	}
	clearCk := []*http.Cookie{{Name: tokenCookie, Path: "/", MaxAge: -1}} //nolint:gosec // expire stale synthetic token cookie
	urls := c.targetURLs()
	for _, u := range urls {
		c.jar.SetCookies(u, clearCk)
	}
	if tok == "" {
		return
	}
	for _, u := range urls {
		c.jar.SetCookies(u, []*http.Cookie{{ //nolint:gosec // synthetic jar entry; Secure breaks http:// httptest servers
			Name:  tokenCookie,
			Value: tok,
			Path:  "/",
		}})
	}
}

func normalizeAccessToken(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 7 && strings.EqualFold(s[:7], "Bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	return s
}

func (c *Client) setToken(tok string) {
	c.stateMu.Lock()
	c.accessToken = strings.TrimSpace(tok)
	c.sessionVerifiedAt = time.Time{}
	if c.accessToken == "" {
		c.tokenExpiresAt = time.Time{}
	} else {
		c.tokenExpired = false
	}
	c.stateMu.Unlock()
}

func (c *Client) setTokenExpired(expired bool) {
	c.stateMu.Lock()
	c.tokenExpired = expired
	c.stateMu.Unlock()
}

func (c *Client) isTokenOnlyExpired() bool {
	if c.email != "" || c.canBrowserLogin() {
		return false
	}
	c.stateMu.RLock()
	expired := c.tokenExpired
	c.stateMu.RUnlock()
	return expired
}

func (c *Client) currentToken() string {
	c.stateMu.RLock()
	tok := c.accessToken
	c.stateMu.RUnlock()
	if tok != "" {
		return tok
	}
	if c.jar == nil {
		return ""
	}
	for _, u := range c.targetURLs() {
		for _, ck := range c.jar.Cookies(u) {
			if ck.Name == tokenCookie {
				if v := normalizeAccessToken(ck.Value); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func (c *Client) setTokenExpiry(exp time.Time) {
	c.stateMu.Lock()
	c.tokenExpiresAt = exp.UTC()
	c.stateMu.Unlock()
}

func (c *Client) isTokenExpiringSoon() bool {
	c.stateMu.RLock()
	exp := c.tokenExpiresAt
	c.stateMu.RUnlock()
	if exp.IsZero() {
		return false
	}
	return !exp.After(c.now().Add(30 * time.Second))
}

func (c *Client) hasRefreshCookie() bool {
	if c.jar == nil {
		return false
	}
	for _, u := range c.targetURLs() {
		for _, ck := range c.jar.Cookies(u) {
			if ck.Name != tokenCookie && strings.Contains(strings.ToLower(ck.Name), "refresh") && strings.TrimSpace(ck.Value) != "" {
				return true
			}
		}
	}
	return false
}

func (c *Client) hasAnyJarCookie() bool {
	if c.jar == nil {
		return false
	}
	for _, u := range c.targetURLs() {
		for _, ck := range c.jar.Cookies(u) {
			if ck.Name != tokenCookie && strings.TrimSpace(ck.Value) != "" {
				return true
			}
		}
	}
	return false
}

func (c *Client) markSessionVerified() {
	c.stateMu.Lock()
	c.sessionVerifiedAt = c.now()
	c.tokenExpired = false
	c.stateMu.Unlock()
}

func (c *Client) clearSessionVerified() {
	c.stateMu.Lock()
	c.sessionVerifiedAt = time.Time{}
	c.stateMu.Unlock()
}

func (c *Client) sessionRecentlyVerified() bool {
	if c.currentToken() == "" {
		return false
	}
	c.stateMu.RLock()
	verifiedAt := c.sessionVerifiedAt
	c.stateMu.RUnlock()
	if verifiedAt.IsZero() {
		return false
	}
	return c.now().Sub(verifiedAt) < sessionVerifyTTL
}

func (c *Client) setDirectStuck(err error) {
	c.stateMu.Lock()
	c.directStuck = err
	c.stateMu.Unlock()
}

func (c *Client) getDirectStuck() error {
	c.stateMu.RLock()
	err := c.directStuck
	c.stateMu.RUnlock()
	return err
}

func (c *Client) setAccountInfo(userid, email string) {
	c.stateMu.Lock()
	if userid = strings.TrimSpace(userid); userid != "" {
		c.accountUserID = userid
	}
	if email = strings.TrimSpace(email); email != "" {
		c.accountEmail = email
	}
	c.stateMu.Unlock()
}

func (c *Client) currentUserID() string {
	c.stateMu.RLock()
	uid := c.accountUserID
	c.stateMu.RUnlock()
	return uid
}

func (c *Client) setMeta(bountyID string, fn func(*bountyMeta)) {
	if bountyID == "" {
		return
	}
	c.metaMu.Lock()
	defer c.metaMu.Unlock()
	m := c.meta[bountyID]
	m.BountyID = bountyID
	fn(&m)
	c.meta[bountyID] = m
}

func (c *Client) getMeta(bountyID string) (bountyMeta, bool) {
	c.metaMu.Lock()
	defer c.metaMu.Unlock()
	m, ok := c.meta[bountyID]
	return m, ok
}

func (c *Client) metaCount() int {
	c.metaMu.Lock()
	defer c.metaMu.Unlock()
	return len(c.meta)
}

// BrowserSession returns a weblogin.Session for the shared login browser's
// CyberBay tab, restoring saved cookies across restarts.
func (c *Client) BrowserSession() weblogin.Session { return webSession{c} }

type webSession struct{ c *Client }

func (s webSession) Hosts() []string {
	if sj, ok := s.c.jar.(*sessionjar.Jar); ok {
		return sj.Hosts()
	}
	return nil
}

func (s webSession) Saved(host string) []*http.Cookie {
	if sj, ok := s.c.jar.(*sessionjar.Jar); ok {
		return sj.Saved(host)
	}
	return nil
}

// flexFloat decodes JSON numbers or numeric strings (e.g. "1000", "1,500.50", "", null).
type flexFloat float64

func (f *flexFloat) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = 0
		return nil
	}
	var num float64
	if err := json.Unmarshal(trimmed, &num); err == nil {
		*f = flexFloat(num)
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.ReplaceAll(strings.TrimSpace(s), ",", "")
		if s == "" {
			*f = 0
			return nil
		}
		v, perr := strconv.ParseFloat(s, 64)
		if perr != nil {
			return perr
		}
		*f = flexFloat(v)
		return nil
	}
	return fmt.Errorf("cyberbay: invalid numeric value %s", string(trimmed))
}

func (f flexFloat) Float64() float64 { return float64(f) }

// flexInt decodes JSON integers/numbers or quoted numeric strings (e.g. "123", "1,500", "", null).
type flexInt int

func (i *flexInt) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*i = 0
		return nil
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err == nil {
		*i = flexInt(n)
		return nil
	}
	var num float64
	if err := json.Unmarshal(trimmed, &num); err == nil && !math.IsNaN(num) && !math.IsInf(num, 0) && math.Trunc(num) == num {
		if v, perr := strconv.Atoi(strconv.FormatFloat(num, 'f', 0, 64)); perr == nil {
			*i = flexInt(v)
			return nil
		}
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.ReplaceAll(strings.TrimSpace(s), ",", "")
		if s == "" {
			*i = 0
			return nil
		}
		if v, perr := strconv.Atoi(s); perr == nil {
			*i = flexInt(v)
			return nil
		}
		if fv, perr := strconv.ParseFloat(s, 64); perr == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) && math.Trunc(fv) == fv {
			if v, ierr := strconv.Atoi(strconv.FormatFloat(fv, 'f', 0, 64)); ierr == nil {
				*i = flexInt(v)
				return nil
			}
		}
		return fmt.Errorf("cyberbay: invalid integer value %q", s)
	}
	return fmt.Errorf("cyberbay: invalid integer value %s", string(trimmed))
}

func (i flexInt) Int() int { return int(i) }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

func parseTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}
