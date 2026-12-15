package web

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestBudgetFor(t *testing.T) {
	for _, tt := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/", budgetPages},
		{http.MethodGet, "/programs/hackerone/x", budgetPages},
		{http.MethodGet, "/api/v1/programs", budgetAPI},
		{http.MethodGet, "/api/v1/match", budgetAPI},
		{http.MethodPost, "/api/v1/match", budgetBulk},
		{http.MethodGet, "/static/app.js", -1},
		{http.MethodGet, "/healthz", -1},
	} {
		if got := budgetFor(httptest.NewRequest(tt.method, tt.path, nil)); got != tt.want {
			t.Errorf("%s %s: budget %d, want %d", tt.method, tt.path, got, tt.want)
		}
	}
}

func TestClientKey(t *testing.T) {
	req := func(remote, cf string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if cf != "" {
			r.Header.Set("CF-Connecting-IP", cf)
		}
		return r
	}
	trusting, plain := newVisitorLimiter("CF-Connecting-IP", nil), newVisitorLimiter("", nil)
	for _, tt := range []struct {
		l    *visitorLimiter
		r    *http.Request
		want string
	}{
		{trusting, req("127.0.0.1:5000", "203.0.113.7"), "203.0.113.7"},
		{trusting, req("127.0.0.1:5000", ""), "127.0.0.1"},
		{plain, req("198.51.100.2:5000", "203.0.113.7"), "198.51.100.2"}, // the header isn't trusted
		{trusting, req("127.0.0.1:5000", "2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64"},
		{trusting, req("127.0.0.1:5000", "::ffff:203.0.113.7"), "203.0.113.7"},
	} {
		if got := tt.l.clientKey(tt.r); got != tt.want {
			t.Errorf("clientKey = %q, want %q", got, tt.want)
		}
	}
}

// A visitor's burst is allowed, then they wait; another visitor isn't
// held up, and the budget comes back with time.
func TestVisitorLimiter(t *testing.T) {
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	l := newVisitorLimiter("CF-Connecting-IP", func() time.Time { return now })
	from := func(ip, method, path string) *http.Request {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("CF-Connecting-IP", ip)
		return r
	}
	for i := range visitorBudgets[budgetBulk].burst {
		if ok, _ := l.allow(from("203.0.113.1", http.MethodPost, "/api/v1/match")); !ok {
			t.Fatalf("bulk check %d refused within the burst", i+1)
		}
	}
	ok, wait := l.allow(from("203.0.113.1", http.MethodPost, "/api/v1/match"))
	if ok || wait < time.Second || wait > 13*time.Second {
		t.Errorf("past the burst: allowed %v, wait %v", ok, wait)
	}
	if ok, _ := l.allow(from("203.0.113.1", http.MethodGet, "/programs")); !ok {
		t.Error("pages share the bulk budget")
	}
	if ok, _ := l.allow(from("203.0.113.2", http.MethodPost, "/api/v1/match")); !ok {
		t.Error("another visitor was held up")
	}
	now = now.Add(wait)
	if ok, _ := l.allow(from("203.0.113.1", http.MethodPost, "/api/v1/match")); !ok {
		t.Errorf("still refused after waiting %v", wait)
	}
}

func TestBudgetsFor(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		method, path string
		want         []int
	}{
		{http.MethodGet, "/programs", []int{budgetPages}},
		{http.MethodGet, "/api/v1/disclosed", []int{budgetAPI, budgetAPIHour}},
		{http.MethodPost, "/api/v1/match", []int{budgetBulk, budgetAPIHour}},
		{http.MethodGet, "/api/v1/openapi.json", []int{budgetAPI}},
		{http.MethodGet, "/static/app.js", nil},
	} {
		if got := budgetsFor(httptest.NewRequest(tt.method, tt.path, nil)); !slices.Equal(got, tt.want) {
			t.Errorf("%s %s: budgets %v, want %v", tt.method, tt.path, got, tt.want)
		}
	}
}

// The API's hourly budget: 20 quick calls, then one every 5 minutes, shared
// with the bulk checks; pages and the API's description go on; a refused
// call takes nothing; a pause under visitorIdle doesn't reset it.
func TestAPIHourBudget(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	l := newVisitorLimiter("CF-Connecting-IP", func() time.Time { return now })
	from := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("CF-Connecting-IP", "203.0.113.20")
		return r
	}
	burst := visitorBudgets[budgetAPIHour].burst
	for i := range burst {
		now = now.Add(2 * time.Second) // a few a minute: never the minute's budget
		if ok, _ := l.allow(from(http.MethodGet, "/api/v1/disclosed")); !ok {
			t.Fatalf("API call %d refused within the hour's burst", i+1)
		}
	}
	ok, wait := l.allow(from(http.MethodGet, "/api/v1/programs/hackerone/acme"))
	if ok || wait < time.Minute || wait > 5*time.Minute {
		t.Fatalf("past the hour's burst: allowed %v, wait %v", ok, wait)
	}
	if ok, _ := l.allow(from(http.MethodPost, "/api/v1/match")); ok {
		t.Error("the bulk checks don't share the hour's budget")
	}
	for _, p := range []string{"/programs", "/api/v1/openapi.json"} {
		if ok, _ := l.allow(from(http.MethodGet, p)); !ok {
			t.Errorf("%s refused with the hour's API budget spent", p)
		}
	}
	// Refused calls took nothing from the minute's budget: its burst less
	// the hour's is still there once the hour lets one through.
	now = now.Add(wait)
	if ok, _ := l.allow(from(http.MethodGet, "/api/v1/disclosed")); !ok {
		t.Errorf("still refused after waiting %v", wait)
	}
	if ok, _ := l.allow(from(http.MethodGet, "/api/v1/disclosed")); ok {
		t.Error("two calls allowed after one's wait")
	}
	// An hour's pause gives back 12, not the whole burst, and the visitor
	// outlasts a sweep of idle ones.
	now = now.Add(time.Hour)
	l.forgetIdle(now)
	got := 0
	for range burst {
		if ok, _ := l.allow(from(http.MethodGet, "/api/v1/disclosed")); ok {
			got++
		}
	}
	if got < 11 || got > 13 {
		t.Errorf("after an hour's pause %d calls allowed, want about 12", got)
	}
	l.forgetIdle(now.Add(visitorIdle - time.Minute))
	if len(l.visitors) != 1 {
		t.Error("a visitor idle under visitorIdle was forgotten")
	}
	l.forgetIdle(now.Add(visitorIdle + time.Minute))
	if len(l.visitors) != 0 {
		t.Error("a visitor idle past visitorIdle was kept")
	}
}

// Only a read-only copy limits visitors and lets its pages be cached.
func TestDemoLimitsAndCaching(t *testing.T) {
	demo := newTestEnv(t, func(d *Deps) { d.ReadOnly, d.ClientIPHeader = true, "CF-Connecting-IP" })
	full := newTestEnv(t)
	get := func(e *testEnv, ip, path string) *http.Response {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.srv.URL+path, nil)
		req.Header.Set("CF-Connecting-IP", ip)
		res, err := e.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res
	}
	if cc := get(demo, "203.0.113.9", "/stats").Header.Get("Cache-Control"); cc != demoCache {
		t.Errorf("demo page Cache-Control %q", cc)
	}
	if cc := get(demo, "203.0.113.9", "/no-such-page").Header.Get("Cache-Control"); cc == demoCache {
		t.Error("a demo's 404 is cacheable")
	}
	if cc := get(full, "203.0.113.9", "/stats").Header.Get("Cache-Control"); cc == demoCache {
		t.Error("a full install's page is cacheable")
	}
	var last *http.Response
	for range visitorBudgets[budgetAPI].burst + 1 {
		last = get(demo, "203.0.113.10", "/api/v1/status")
	}
	if last.StatusCode != http.StatusTooManyRequests || last.Header.Get("Retry-After") == "" {
		t.Errorf("demo API past its burst: %d, Retry-After %q", last.StatusCode, last.Header.Get("Retry-After"))
	}
	if res := get(demo, "203.0.113.11", "/api/v1/status"); res.StatusCode != http.StatusOK {
		t.Errorf("another visitor got %d", res.StatusCode)
	}
	for range visitorBudgets[budgetAPI].burst + 1 {
		last = get(full, "203.0.113.10", "/api/v1/status")
	}
	if last.StatusCode != http.StatusOK {
		t.Errorf("a full install limited its user: %d", last.StatusCode)
	}
}
