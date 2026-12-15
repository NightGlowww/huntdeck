package web

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// Images opened on their own get a policy that lets the browser's own
// viewer style them, and pages keep theirs.
func TestImagePolicy(t *testing.T) {
	e := newTestEnv(t)
	for path, image := range map[string]bool{
		"/programs/fake/acme/og.png": true, "/static/og.png": true, "/favicon.ico": true, "/apple-touch-icon.png": true,
		"/static/favicon.svg": false, "/programs/fake/acme": false,
	} {
		res, _ := e.do(e.client(), http.MethodGet, path, nil, nil)
		if csp := res.Header.Get("Content-Security-Policy"); res.StatusCode != http.StatusOK || (csp == imagePolicy) != image {
			t.Errorf("%s = %d, CSP %q", path, res.StatusCode, csp)
		}
	}
}

// Pre-clearance (Deps.TurnstileSitekey) is all that moves the pages'
// policy: Cloudflare's Turnstile may then be loaded and framed, and the
// site key reaches the scripts on <html>. Unset, every header and page is
// exactly as it was.
func TestTurnstilePolicy(t *testing.T) {
	t.Parallel()
	const key = "1x00000000000000000000BB"
	const base = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self' 'nonce-N'"
	const tail = "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	nonce := regexp.MustCompile(`'nonce-[A-Za-z0-9+/]{22}=='`)
	for _, tt := range []struct {
		name, sitekey, csp string
	}{
		{"off", "", base + "; " + tail},
		{"on", key, base + " https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; " + tail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newTestEnv(t, func(d *Deps) { d.TurnstileSitekey = tt.sitekey })
			for _, path := range []string{"/", "/programs/fake/acme", "/api", "/api/v1/programs"} {
				res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
				if got := nonce.ReplaceAllString(res.Header.Get("Content-Security-Policy"), "'nonce-N'"); got != tt.csp {
					t.Errorf("%s: CSP %q, want %q", path, got, tt.csp)
				}
				if has := strings.Contains(body, `data-turnstile="`+key+`"`); has != (tt.sitekey != "" && !strings.HasPrefix(path, "/api/")) {
					t.Errorf("%s: site key on the page = %v", path, has)
				}
			}
		})
	}
}

// Each answer's policy carries a fresh nonce (for Cloudflare's injected
// bot detection) and still refuses any other inline script.
func TestCSPNonce(t *testing.T) {
	e := newTestEnv(t)
	nonce := regexp.MustCompile(`script-src 'self' 'nonce-([A-Za-z0-9+/]{22}==)';`)
	seen := map[string]bool{}
	for _, path := range []string{"/", "/", "/programs"} {
		res, body := e.do(e.client(), http.MethodGet, path, nil, nil)
		csp := res.Header.Get("Content-Security-Policy")
		m := nonce.FindStringSubmatch(csp)
		if m == nil || strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("%s: CSP %q", path, csp)
		}
		if seen[m[1]] {
			t.Errorf("nonce %q used twice", m[1])
		}
		seen[m[1]] = true
		if strings.Contains(body, m[1]) {
			t.Errorf("%s: the page itself uses the nonce", path)
		}
	}
}
