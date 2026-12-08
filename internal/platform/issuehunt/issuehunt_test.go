package issuehunt

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func newTestClient(t *testing.T, opts Options) *Client {
	t.Helper()
	if opts.Rate == 0 {
		opts.Rate = 1000
	}
	c, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.http = httpclient.New(httpclient.Options{
		RatePerSecond: 1000,
		Burst:         100,
		MaxAttempts:   3,
		BaseBackoff:   time.Millisecond,
		RateLimitWait: time.Millisecond,
		Sleep:         func(context.Context, time.Duration) error { return nil },
	})
	return c
}

func TestDefaultsAndCredentials(t *testing.T) {
	tests := []struct {
		name           string
		opts           Options
		wantAuth       bool
		wantCredName   string
		wantReportsCfg bool
		wantBase       string
		wantWeb        string
		wantRate       float64
		wantConc       int
	}{
		{
			name:           "defaults with empty options",
			opts:           Options{},
			wantAuth:       false,
			wantReportsCfg: false,
			wantBase:       "https://api.issuehunt.io",
			wantWeb:        "https://issuehunt.io",
			wantRate:       1.5,
			wantConc:       2,
		},
		{
			name:           "api key sets API key credential",
			opts:           Options{APIKey: "ihk_sample000000000000000000000000000000000000000000000000000000000000"},
			wantAuth:       true,
			wantCredName:   "API key",
			wantReportsCfg: true,
			wantBase:       "https://api.issuehunt.io",
			wantWeb:        "https://issuehunt.io",
		},
		{
			name:           "Bearer prefix is stripped cleanly",
			opts:           Options{APIKey: "Bearer ihk_sample123"},
			wantAuth:       true,
			wantCredName:   "API key",
			wantReportsCfg: true,
			wantBase:       "https://api.issuehunt.io",
			wantWeb:        "https://issuehunt.io",
		},
		{
			name:           "public only ignores APIKey",
			opts:           Options{APIKey: "ihk_sample123", PublicOnly: true},
			wantAuth:       false,
			wantReportsCfg: false,
			wantBase:       "https://api.issuehunt.io",
			wantWeb:        "https://issuehunt.io",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(tc.opts)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if c.Name() != "issuehunt" {
				t.Errorf("Name() = %q, want issuehunt", c.Name())
			}
			if c.base.String() != tc.wantBase {
				t.Errorf("base = %q, want %q", c.base.String(), tc.wantBase)
			}
			if c.web.String() != tc.wantWeb {
				t.Errorf("web = %q, want %q", c.web.String(), tc.wantWeb)
			}
			if tc.wantConc > 0 && c.concurrency != tc.wantConc {
				t.Errorf("concurrency = %d, want %d", c.concurrency, tc.wantConc)
			}
			if c.authenticated() != tc.wantAuth {
				t.Errorf("authenticated() = %v, want %v", c.authenticated(), tc.wantAuth)
			}
			if c.ReportsConfigured() != tc.wantReportsCfg {
				t.Errorf("ReportsConfigured() = %v, want %v", c.ReportsConfigured(), tc.wantReportsCfg)
			}
			creds := c.Credentials()
			if tc.wantAuth {
				if len(creds) != 1 || creds[0].Name != tc.wantCredName {
					t.Errorf("Credentials() = %+v, want [%s]", creds, tc.wantCredName)
				}
				if strings.HasPrefix(c.apiKey, "Bearer ") {
					t.Errorf("apiKey still has Bearer prefix")
				}
			} else {
				if len(creds) != 0 {
					t.Errorf("Credentials() = %+v, want nil", creds)
				}
				if c.Account() != "" {
					t.Errorf("Account() = %q, want empty", c.Account())
				}
			}
		})
	}
}

func TestParseTimeJSDateAndRFC3339(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string // RFC3339 UTC, or "" for nil
	}{
		{
			name: "RFC3339 with millis",
			raw:  "2024-08-09T03:59:43.000Z",
			want: "2024-08-09T03:59:43Z",
		},
		{
			name: "RFC3339 with offset",
			raw:  "2025-05-01T21:00:00+09:00",
			want: "2025-05-01T12:00:00Z",
		},
		{
			name: "JS Date.toString UTC",
			raw:  "Fri Nov 27 2026 10:40:36 GMT+0000 (Coordinated Universal Time)",
			want: "2026-11-27T10:40:36Z",
		},
		{
			name: "JS Date.toString JST",
			raw:  "Thu Feb 13 2025 18:08:29 GMT+0900 (Japan Standard Time)",
			want: "2025-02-13T09:08:29Z",
		},
		{
			name: "empty",
			raw:  "",
			want: "",
		},
		{
			name: "invalid",
			raw:  "not-a-timestamp",
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parseTime(tc.raw)
			if tc.want == "" {
				if got != nil {
					t.Fatalf("parseTime(%q) = %v, want nil", tc.raw, got)
				}
				return
			}
			if got == nil {
				t.Fatalf("parseTime(%q) = nil, want %s", tc.raw, tc.want)
			}
			if got.UTC().Format(time.RFC3339) != tc.want {
				t.Errorf("parseTime(%q) = %s, want %s", tc.raw, got.UTC().Format(time.RFC3339), tc.want)
			}
		})
	}
}

func TestAuthAndPlainTextErrorsAndRetries(t *testing.T) {
	t.Run("plain text 401 marks credential refused and returns ErrAuth", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("User not logged in"))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, APIKey: "ihk_bad_token"})
		listing, err := c.ListPrograms(context.Background())
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("expected ErrAuth, got %v", err)
		}
		if listing.Complete {
			t.Fatal("expected Complete=false on 401")
		}
		if !strings.Contains(err.Error(), "User not logged in") {
			t.Errorf("expected plain text error body in err, got %v", err)
		}
		creds := c.Credentials()
		if len(creds) != 1 || !creds[0].Stuck || creds[0].Failure == "" {
			t.Errorf("expected stuck refused credential, got %+v", creds)
		}
	})

	t.Run("plain text 403 404 422 do not fail JSON decoding", func(t *testing.T) {
		for _, tc := range []struct {
			code int
			body string
		}{
			{403, "Forbidden"},
			{404, "Program with ID missing-slug does not exist"},
			{422, "Something went wrong with the request."},
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})
			err := c.getJSON(context.Background(), "/programs/missing-slug", nil)
			srv.Close()
			if !isHTTPStatus(err, tc.code) {
				t.Fatalf("status %d: got err=%v", tc.code, err)
			}
			if !strings.Contains(err.Error(), tc.body) {
				t.Errorf("status %d: expected body %q in error %v", tc.code, tc.body, err)
			}
		}
	})

	t.Run("429 and 5xx retry and record Stats", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			switch n {
			case 1:
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte("Too Many Requests"))
			case 2:
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("Bad Gateway"))
			default:
				_, _ = w.Write(readFixture(t, "user_authenticated.json"))
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, APIKey: "ihk_valid_token"})
		uid, err := c.ensureAuth(context.Background())
		if err != nil {
			t.Fatalf("ensureAuth: %v", err)
		}
		if uid != "00000000-0000-0000-0000-000000000001" {
			t.Errorf("uid = %q", uid)
		}
		reqs, limited := c.Stats()
		if reqs != 3 || limited != 1 {
			t.Errorf("Stats() = (%d, %d), want (3, 1)", reqs, limited)
		}
		if got := c.Account(); got != "sample_user" {
			t.Errorf("Account() = %q, want sample_user", got)
		}
	})
}

func TestListProgramsPaginationCacheAndFields(t *testing.T) {
	var detailCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("visibility") {
			t.Errorf("unexpected visibility query param on %s", r.URL.String())
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte("Something went wrong with the request."))
			return
		}
		if r.Header.Get("Authorization") != "Bearer ihk_sample_key" {
			t.Errorf("missing/wrong Authorization header on %s: %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/users/authenticated":
			_, _ = w.Write(readFixture(t, "user_authenticated.json"))
		case "/programs":
			if r.URL.Query().Get("perPage") != "200" {
				t.Errorf("expected perPage=200, got %q", r.URL.Query().Get("perPage"))
			}
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write(readFixture(t, "programs_p2.json"))
			} else {
				_, _ = w.Write(readFixture(t, "programs_p1.json"))
			}
		case "/programs/acme-bounty":
			detailCalls.Add(1)
			_, _ = w.Write(readFixture(t, "program_detail.json"))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, WebURL: "https://issuehunt.io", APIKey: "ihk_sample_key"})
	listing, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if !listing.Complete {
		t.Fatal("expected Complete=true")
	}
	if len(listing.Programs) != 4 {
		t.Fatalf("got %d programs, want 4", len(listing.Programs))
	}
	if c.Account() != "sample_user" {
		t.Errorf("Account() = %q, want sample_user", c.Account())
	}

	byHandle := map[string]platform.Program{}
	for _, p := range listing.Programs {
		byHandle[p.Handle] = p
	}

	// acme-bounty: public, open, JPY, rewards 10000..300000, en policy preferred over jp
	acme := byHandle["acme-bounty"]
	if acme.PlatformID != "00000000-0000-0000-0000-000000000101" || acme.Private || acme.State != platform.StateOpen {
		t.Errorf("acme identity/state = %+v", acme)
	}
	if !acme.OffersBounty || acme.Currency != "JPY" || acme.BountyMin == nil || *acme.BountyMin != 10000 || acme.BountyMax == nil || *acme.BountyMax != 300000 {
		t.Errorf("acme bounty = offers:%v cur:%q min:%v max:%v", acme.OffersBounty, acme.Currency, acme.BountyMin, acme.BountyMax)
	}
	if !strings.Contains(acme.Policy, "## Program Terms") || strings.Contains(acme.Policy, "プログラム規約") {
		t.Errorf("acme policy should prefer en over jp, got %q", acme.Policy)
	}
	if acme.StartedAt == nil || acme.StartedAt.UTC().Format(time.RFC3339) != "2025-02-13T09:08:29Z" {
		t.Errorf("acme StartedAt = %v", acme.StartedAt)
	}
	if acme.Requirements == nil || acme.Requirements.Application {
		t.Errorf("acme Requirements = %+v", acme.Requirements)
	}

	// beta-vdp: frozen -> StatePaused, vdp -> OffersBounty=false, jp fallback policy
	beta := byHandle["beta-vdp"]
	if beta.State != platform.StatePaused || beta.OffersBounty || beta.Currency != "" {
		t.Errorf("beta = state:%q offers:%v cur:%q", beta.State, beta.OffersBounty, beta.Currency)
	}
	if !strings.Contains(beta.Policy, "脆弱性開示ポリシー") {
		t.Errorf("beta should fall back to jp policy, got %q", beta.Policy)
	}

	// gamma-app-only: visibility=application -> Requirements.Application=true, Private=false
	gamma := byHandle["gamma-app-only"]
	if gamma.Private || gamma.Requirements == nil || !gamma.Requirements.Application {
		t.Errorf("gamma = private:%v req:%+v", gamma.Private, gamma.Requirements)
	}

	// delta-internal-points: activated=false -> StateClosed, invite -> Private=true, point -> OffersBounty=false
	delta := byHandle["delta-internal-points"]
	if !delta.Private || delta.State != platform.StateClosed || delta.OffersBounty || delta.Currency != "" {
		t.Errorf("delta = private:%v state:%q offers:%v cur:%q", delta.Private, delta.State, delta.OffersBounty, delta.Currency)
	}

	// FetchScopeDetail for cached acme-bounty must make 0 extra HTTP calls.
	entries, detail, err := c.FetchScopeDetail(context.Background(), acme)
	if err != nil {
		t.Fatalf("FetchScopeDetail(acme): %v", err)
	}
	if detailCalls.Load() != 0 {
		t.Errorf("expected cached FetchScopeDetail to make 0 HTTP calls, got %d", detailCalls.Load())
	}
	// Comma-split "*.example.com, api.example.com" + "com.example.ios" -> 3 entries, all InScope: true.
	if len(entries) != 3 {
		t.Fatalf("got %d scope entries, want 3: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if !e.InScope {
			t.Errorf("expected InScope=true on %+v", e)
		}
	}
	if entries[0].Identifier != "*.example.com" || entries[0].AssetType != scope.AssetWildcard {
		t.Errorf("entry[0] = %+v", entries[0])
	}
	if entries[1].Identifier != "api.example.com" || entries[1].AssetType != scope.AssetDomain {
		t.Errorf("entry[1] = %+v", entries[1])
	}
	if entries[0].PlatformID != "" || entries[1].PlatformID != "" {
		t.Errorf("split group entries must not share PlatformID, got %q / %q", entries[0].PlatformID, entries[1].PlatformID)
	}
	if entries[2].Identifier != "com.example.ios" || entries[2].AssetType != scope.AssetIOS || entries[2].MaxSeverity != platform.SeverityHigh {
		t.Errorf("entry[2] = %+v", entries[2])
	}
	if len(detail.Rewards) != 2 {
		t.Fatalf("got %d reward rows, want 2 (Default + VRT): %+v", len(detail.Rewards), detail.Rewards)
	}
	if detail.Rewards[0].Low.Min != 0 || detail.Rewards[0].Low.Max != 10000 || detail.Rewards[0].Critical.Min != 100000 || detail.Rewards[0].Critical.Max != 300000 {
		t.Errorf("unexpected default reward row: %+v", detail.Rewards[0])
	}
	if detail.Rewards[1].Scope != "server_security_misconfiguration" || detail.Rewards[1].High.Min != 50000 || detail.Rewards[1].High.Max != 100000 {
		t.Errorf("unexpected VRT reward row: %+v", detail.Rewards[1])
	}

	// gamma-app-only has visibility=application and empty scopeGroups & contents -> ErrScopeUnavailable
	if _, _, err := c.FetchScopeDetail(context.Background(), gamma); !errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("expected ErrScopeUnavailable for unapproved application program, got %v", err)
	}
}

func TestListProgramsPublicOnlyAndPartialFailure(t *testing.T) {
	t.Run("public only omits Authorization header", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				t.Errorf("unexpected Authorization header in PublicOnly mode: %q", r.Header.Get("Authorization"))
			}
			if r.URL.Path != "/programs" {
				t.Errorf("unexpected path %s in PublicOnly mode", r.URL.Path)
			}
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write(readFixture(t, "programs_p2.json"))
			} else {
				_, _ = w.Write(readFixture(t, "programs_p1.json"))
			}
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true, APIKey: "should-not-be-sent"})
		listing, err := c.ListPrograms(context.Background())
		if err != nil || !listing.Complete || len(listing.Programs) != 4 {
			t.Fatalf("PublicOnly ListPrograms = len:%d complete:%v err:%v", len(listing.Programs), listing.Complete, err)
		}
	})

	t.Run("page 2 failure returns partial results with Complete=false", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") == "2" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("Invalid page"))
				return
			}
			_, _ = w.Write(readFixture(t, "programs_p1.json"))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})
		listing, err := c.ListPrograms(context.Background())
		if err == nil {
			t.Fatal("expected error on page 2 failure")
		}
		if listing.Complete {
			t.Fatal("expected Complete=false")
		}
		if len(listing.Programs) != 2 {
			t.Fatalf("expected 2 partial programs from page 1, got %d", len(listing.Programs))
		}
	})

	t.Run("cache miss falls back to GET /programs/{slugOrId}", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/programs/acme-bounty" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(readFixture(t, "program_detail.json"))
		}))
		defer srv.Close()

		c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})
		entries, err := c.FetchScope(context.Background(), platform.Program{Handle: "acme-bounty"})
		if err != nil {
			t.Fatalf("FetchScope fallback: %v", err)
		}
		if len(entries) != 2 {
			t.Fatalf("expected 2 entries, got %d", len(entries))
		}
	})
}

func TestFetchReportsAndActivitiesWithMessages(t *testing.T) {
	var msgCalls901, msgCalls902, msgCalls903 atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/authenticated":
			_, _ = w.Write(readFixture(t, "user_authenticated.json"))
		case "/users/00000000-0000-0000-0000-000000000001/activities":
			_, _ = w.Write(readFixture(t, "user_activities.json"))
		case "/reports":
			if r.URL.Query().Get("perPage") != "200" {
				t.Errorf("expected perPage=200, got %q", r.URL.Query().Get("perPage"))
			}
			_, _ = w.Write(readFixture(t, "reports_p1.json"))
		case "/reports/00000000-0000-0000-0000-000000000901/messages":
			msgCalls901.Add(1)
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`{"data":[],"page":2,"perPage":100,"total":3}`))
				return
			}
			_, _ = w.Write([]byte(`{
				"data": [
					{
						"id": "msg-2",
						"body": "  Thanks for the report!\r\nPlease confirm the fix.  ",
						"createdAt": "2025-05-02T10:00:00Z",
						"sender": {"id": "00000000-0000-0000-0000-000000000777", "uniqueName": "triage_alice", "role": "triage"}
					},
					{
						"id": "msg-internal",
						"internal": true,
						"body": "INTERNAL NOTE THAT MUST NEVER BE STORED",
						"createdAt": "2025-05-02T11:00:00Z",
						"sender": {"id": "00000000-0000-0000-0000-000000000777", "uniqueName": "triage_alice", "role": "staff"}
					},
					{
						"id": "msg-1",
						"body": "Reproduced on staging.",
						"createdAt": "2025-05-01T15:00:00Z",
						"sender": {"id": "00000000-0000-0000-0000-000000000001", "uniqueName": "sample_user"}
					},
					{
						"id": "msg-3",
						"body": "Reward processed by program.",
						"createdAt": "2025-05-03T09:00:00Z",
						"sender": {"id": "00000000-0000-0000-0000-000000000888", "displayName": "Acme Sec", "role": "organization"}
					}
				],
				"page": 1,
				"perPage": 100,
				"total": 4
			}`))
		case "/reports/00000000-0000-0000-0000-000000000902/messages":
			msgCalls902.Add(1)
			w.WriteHeader(http.StatusNotFound)
		case "/reports/00000000-0000-0000-0000-000000000903/messages":
			msgCalls903.Add(1)
			t.Fatalf("report 903 has messages.count=0 and must not request /messages")
		default:
			t.Errorf("unexpected request %s", r.URL.String())
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, APIKey: "ihk_sample_key"})
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), nil, 100, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	if err != nil {
		t.Fatalf("FetchReports: %v", err)
	}
	if !complete {
		t.Fatal("expected complete=true")
	}
	if len(got) != 3 {
		t.Fatalf("got %d reports, want 3", len(got))
	}
	if msgCalls901.Load() != 1 || msgCalls902.Load() != 1 || msgCalls903.Load() != 0 {
		t.Fatalf("unexpected message call counts: 901=%d 902=%d 903=%d", msgCalls901.Load(), msgCalls902.Load(), msgCalls903.Load())
	}

	// Report 901: resolved, 2 rewarded money events (100000 + 50000), severity changed medium -> high
	r1 := got[0]
	if r1.State != platform.ReportResolved || r1.Severity != platform.SeverityHigh || !r1.SeverityChanged || !r1.Detailed {
		t.Errorf("r1 = %+v", r1)
	}
	if !r1.PaymentsKnown || len(r1.Payments) != 2 {
		t.Fatalf("r1 payments = known:%v %+v", r1.PaymentsKnown, r1.Payments)
	}
	var sum float64
	for _, p := range r1.Payments {
		if p.Currency != "JPY" {
			t.Errorf("payment currency = %q, want JPY", p.Currency)
		}
		sum += p.Amount
	}
	if sum != 150000 {
		t.Errorf("r1 bounty sum = %v, want 150000", sum)
	}
	if r1.Comments != 3 || r1.Unread {
		t.Errorf("r1 comments=%d unread=%v", r1.Comments, r1.Unread)
	}
	if len(r1.Events) != 3 {
		t.Fatalf("r1 events = %d, want 3 (internal excluded)", len(r1.Events))
	}
	if r1.Events[0].Kind != platform.EventCommentYou || r1.Events[0].Author != "sample_user" || r1.Events[0].AuthorRole != platform.EventRoleYou || r1.Events[0].ExternalID != "msg-1" || r1.Events[0].Body != "Reproduced on staging." {
		t.Errorf("r1.Events[0] = %+v", r1.Events[0])
	}
	if r1.Events[1].Kind != platform.EventCommentProgram || r1.Events[1].Author != "triage_alice" || r1.Events[1].AuthorRole != platform.EventRoleTriage || r1.Events[1].ExternalID != "msg-2" || r1.Events[1].Body != "Thanks for the report!\nPlease confirm the fix." {
		t.Errorf("r1.Events[1] = %+v", r1.Events[1])
	}
	if r1.Events[2].Kind != platform.EventCommentProgram || r1.Events[2].Author != "Acme Sec" || r1.Events[2].AuthorRole != platform.EventRoleProgram || r1.Events[2].ExternalID != "msg-3" {
		t.Errorf("r1.Events[2] = %+v", r1.Events[2])
	}
	if r1.LastHunterActivityAt == nil || !r1.LastHunterActivityAt.Equal(time.Date(2025, 5, 1, 15, 0, 0, 0, time.UTC)) {
		t.Errorf("r1 LastHunterActivityAt = %v", r1.LastHunterActivityAt)
	}
	if r1.LastProgramActivityAt == nil || !r1.LastProgramActivityAt.Equal(time.Date(2025, 5, 3, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("r1 LastProgramActivityAt = %v", r1.LastProgramActivityAt)
	}

	// Report 902: 404 on /messages treated gracefully; Detailed=true, upstream typo status + JS Date.toString() sentAt + unread=true
	r2 := got[1]
	if r2.State != platform.ReportNotApplicable || !r2.Unread || !r2.Detailed {
		t.Errorf("r2 state=%q unread=%v detailed=%v", r2.State, r2.Unread, r2.Detailed)
	}
	if r2.SubmittedAt.UTC().Format(time.RFC3339) != "2026-11-27T10:40:36Z" {
		t.Errorf("r2 SubmittedAt = %v", r2.SubmittedAt)
	}

	// Report 903: "not_reproducible" + point system reward ignored + CVSS score + messages.count=0 -> Detailed=true
	r3 := got[2]
	if r3.State != platform.ReportNotApplicable || len(r3.Payments) != 0 || !r3.Detailed {
		t.Errorf("r3 state=%q detailed=%v payments=%+v", r3.State, r3.Detailed, r3.Payments)
	}
	if r3.CVSS == nil || *r3.CVSS != 3.5 {
		t.Errorf("r3 CVSS = %v, want 3.5", r3.CVSS)
	}

	// Re-run with known marker for 901 and maxDetails=0: 901 must stay Detailed=false and not refetch /messages;
	// 902 is capped by maxDetails=0 -> Detailed=false and not fetched.
	known := map[string]string{
		r1.Key: r1.Marker,
	}
	var second []platform.Report
	complete, err = c.FetchReports(context.Background(), known, 0, func(_ context.Context, rs []platform.Report) error {
		second = append(second, rs...)
		return nil
	})
	if err != nil || !complete {
		t.Fatalf("FetchReports(known, maxDetails=0): complete=%v err=%v", complete, err)
	}
	if msgCalls901.Load() != 1 || msgCalls902.Load() != 1 {
		t.Fatalf("expected no additional message calls, got 901=%d 902=%d", msgCalls901.Load(), msgCalls902.Load())
	}
	if second[0].Detailed || second[1].Detailed {
		t.Fatalf("expected skipped reports Detailed=false, got r1=%v r2=%v", second[0].Detailed, second[1].Detailed)
	}
}

func TestFetchReportsMessagesArrayAnd403Fallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/authenticated":
			_, _ = w.Write(readFixture(t, "user_authenticated.json"))
		case "/users/00000000-0000-0000-0000-000000000001/activities":
			_, _ = w.Write([]byte(`{"data":[],"page":1,"perPage":100,"total":0}`))
		case "/reports":
			_, _ = w.Write([]byte(`{
				"data": [
					{"id":"rep-arr","metadata":{"title":"R1","state":"triaged","sentAt":"2026-06-01T10:00:00Z"},"messages":{"count":1}},
					{"id":"rep-403","metadata":{"title":"R2","state":"new","sentAt":"2026-06-02T10:00:00Z"},"messages":{"count":1}}
				],
				"page":1,"perPage":200,"total":2
			}`))
		case "/reports/rep-arr/messages":
			_, _ = w.Write([]byte(`[
				{"id":"m1","message":"Bot ping","createdAt":"2026-06-01T10:05:00Z","sender":{"id":"bot-1","username":"issuehunt-bot","role":"bot"}}
			]`))
		case "/reports/rep-403/messages":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`forbidden`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, APIKey: "ihk_sample_key"})
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), nil, 1, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	if err != nil || !complete {
		t.Fatalf("FetchReports: complete=%v err=%v", complete, err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d reports, want 2", len(got))
	}
	if !got[0].Detailed || len(got[0].Events) != 1 || got[0].Events[0].AuthorRole != platform.EventRoleBot {
		t.Fatalf("rep-arr = %+v", got[0])
	}
	// rep-403 was gated by maxDetails=1 -> Detailed=false
	if got[1].Detailed {
		t.Fatalf("expected rep-403 gated by maxDetails=1, got Detailed=true")
	}

	// Now allow maxDetails=10 with rep-arr known: rep-arr is skipped (Detailed=false), rep-403 hits 403 -> graceful fallback Detailed=true, 0 events.
	repArrMarker := got[0].Marker
	got = nil
	complete, err = c.FetchReports(context.Background(), map[string]string{"rep-arr": repArrMarker}, 10, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	if err != nil || !complete {
		t.Fatalf("FetchReports 403 fallback: complete=%v err=%v", complete, err)
	}
	if got[0].Detailed {
		t.Fatalf("expected rep-arr skipped by known marker (Detailed=false), got true")
	}
	if !got[1].Detailed || len(got[1].Events) != 0 {
		t.Fatalf("expected rep-403 403 fallback Detailed=true, got %+v", got[1])
	}
}

func TestFetchDisclosuresCountPaginationAndNilFeed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/programs/00000000-0000-0000-0000-000000000101/disclosures":
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write(readFixture(t, "disclosures_p2.json"))
			} else {
				_, _ = w.Write(readFixture(t, "disclosures_p1.json"))
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})

	// p == nil (all-programs feed) returns nil cleanly without hitting server.
	if err := c.FetchDisclosures(context.Background(), nil, 5, func([]platform.Disclosure) (bool, error) {
		t.Fatal("save should not be called when p is nil")
		return false, nil
	}); err != nil {
		t.Fatalf("FetchDisclosures(nil): %v", err)
	}

	var all []platform.Disclosure
	prog := &platform.Program{
		Handle:     "acme-bounty",
		PlatformID: "00000000-0000-0000-0000-000000000101",
	}
	err := c.FetchDisclosures(context.Background(), prog, 10, func(page []platform.Disclosure) (bool, error) {
		all = append(all, page...)
		return true, nil
	})
	if err != nil {
		t.Fatalf("FetchDisclosures(acme): %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("got %d disclosures across 2 count-paginated pages, want 2", len(all))
	}
	if all[0].ID != "00000000-0000-0000-0000-000000000901" || all[0].Severity != platform.SeverityHigh || all[0].Bounty == nil || *all[0].Bounty != 100000 {
		t.Errorf("disclosure[0] = %+v", all[0])
	}
	if all[0].Summary != "Vendor fixed input sanitization" || all[0].Reporter != "Sample Researcher" {
		t.Errorf("disclosure[0] summary/reporter = %q / %q", all[0].Summary, all[0].Reporter)
	}
	if all[1].DisclosedAt.UTC().Format(time.RFC3339) != "2025-02-13T09:08:29Z" || all[1].Summary != "SSRF summary" {
		t.Errorf("disclosure[1] = %+v", all[1])
	}
}

func TestFetchProgramStats(t *testing.T) {
	var orgCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/programs/acme-bounty":
			_, _ = w.Write(readFixture(t, "program_detail.json"))
		case "/programs/gone-program":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Program with ID gone-program does not exist"))
		case "/programs/00000000-0000-0000-0000-000000000101/hof":
			_, _ = w.Write(readFixture(t, "hof.json"))
		case "/organizations/00000000-0000-0000-0000-000000000301":
			orgCalls.Add(1)
			_, _ = w.Write(readFixture(t, "organization.json"))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, PublicOnly: true})
	got := map[string]platform.ProgramStats{}
	err := c.FetchProgramStats(context.Background(), []string{"acme-bounty", "gone-program"}, func(_ []string, stats map[string]platform.ProgramStats) error {
		maps.Copy(got, stats)
		return nil
	})
	if err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d stats, want 1", len(got))
	}
	st := got["acme-bounty"]
	if st.Currency != "JPY" {
		t.Errorf("Currency = %q, want JPY", st.Currency)
	}
	if st.FirstResponseHours == nil || *st.FirstResponseHours != 120 {
		t.Errorf("FirstResponseHours = %v, want 120 (432000/3600)", st.FirstResponseHours)
	}
	if st.HackersThanked == nil || *st.HackersThanked != 3 {
		t.Errorf("HackersThanked = %v, want 3", st.HackersThanked)
	}
	if st.Profile.Introduction != "Acme Corp builds sample cloud software." {
		t.Errorf("Profile.Introduction = %q", st.Profile.Introduction)
	}
	if orgCalls.Load() != 1 {
		t.Errorf("orgCalls = %d, want 1", orgCalls.Load())
	}
}

func TestFetchReportsWithBodyAndCommentsOptions(t *testing.T) {
	var detailCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/authenticated":
			_, _ = w.Write(readFixture(t, "user_authenticated.json"))
		case "/users/00000000-0000-0000-0000-000000000001/activities":
			_, _ = w.Write([]byte(`{"data":[],"page":1,"perPage":100,"total":0}`))
		case "/reports":
			_, _ = w.Write([]byte(`{"data":[
				{"id":"rep-0msg","metadata":{"title":"Zero msg report","state":"triaged","sentAt":"2026-10-01T10:00:00Z"},"program":{"slug":"acme","name":"Acme"},"messages":{"count":0}},
				{"id":"rep-1msg","metadata":{"title":"With msg","state":"triaged","sentAt":"2026-10-02T10:00:00Z"},"program":{"slug":"acme","name":"Acme"},"messages":{"count":1}}
			],"page":1,"perPage":200,"total":2}`))
		case "/reports/rep-1msg/messages":
			_, _ = w.Write([]byte(`[{"id":"m-1","body":"Thanks for submitting","createdAt":"2026-10-02T11:00:00Z","senderRole":"triage","sender":{"displayName":"ih_triage"}}]`))
		case "/reports/rep-0msg":
			detailCalls.Add(1)
			_, _ = w.Write([]byte(`{"description":"Body for zero-message report","poc":"curl -s https://example.com","impact":"Info leak"}`))
		case "/reports/rep-1msg":
			detailCalls.Add(1)
			_, _ = w.Write([]byte(`{"data":{"description":"Body for msg report","poc":"step 1","impact":"RCE"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, APIKey: "ihk_sample_key"})
	var def []platform.Report
	if _, err := c.FetchReports(context.Background(), nil, 10, func(_ context.Context, rs []platform.Report) error {
		def = append(def, rs...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if detailCalls.Load() != 0 || len(def) != 2 || def[0].BodySynced || def[1].BodySynced {
		t.Fatalf("default sync fetched report details: calls=%d reports=%+v", detailCalls.Load(), def)
	}

	ctx := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: false,
	})
	var optIn []platform.Report
	if _, err := c.FetchReports(ctx, nil, 10, func(_ context.Context, rs []platform.Report) error {
		optIn = append(optIn, rs...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if detailCalls.Load() != 2 || len(optIn) != 2 {
		t.Fatalf("opt-in detailCalls=%d len=%d (Messages.Count==0 must not skip IncludeBody!)", detailCalls.Load(), len(optIn))
	}
	if !optIn[0].BodySynced || optIn[0].Body != "Body for zero-message report" || optIn[0].PoC != "curl -s https://example.com" || optIn[0].Impact != "Info leak" {
		t.Fatalf("zero-message report missing write-up: %+v", optIn[0])
	}
	if !optIn[1].BodySynced || optIn[1].Body != "Body for msg report" || len(optIn[1].Events) != 1 || optIn[1].Events[0].Body != "" {
		t.Fatalf("with-msg report write-up or IncludeComments=false wrong: %+v", optIn[1])
	}
}
