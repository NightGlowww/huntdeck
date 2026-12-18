package cyberbay

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/sessionjar"
	"github.com/mdpsec/huntdeck/internal/totp"
	"github.com/mdpsec/huntdeck/internal/weblogin"
)

func mustReadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func TestAuthHeaderNoBearerAndTokenInputFormats(t *testing.T) {
	var seenAuth []string
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			if r.Header.Get("Authorization") != "tok-raw-123" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"AUTH_UNAUTHORIZED","paths":["headers.authorization"]}`))
				return
			}
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/userservice/refresh":
			if got := r.Header.Get("Origin"); got == "" {
				t.Errorf("refresh missing Origin header")
			}
			if got := r.Header.Get("Referer"); got == "" {
				t.Errorf("refresh missing Referer header")
			}
			ck, err := r.Cookie("refreshToken")
			if err != nil || ck.Value != "ref-abc-999" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"AUTH_UNAUTHORIZED"}`))
				return
			}
			_, _ = w.Write([]byte(`{"accessToken":"tok-raw-123","tokenExpiresIn":3600}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Run("strips Bearer and sends raw Authorization without Bearer", func(t *testing.T) {
		seenAuth = nil
		c, err := New(Options{
			BaseURL: srv.URL,
			WebURL:  srv.URL,
			Token:   "Bearer tok-raw-123",
			Rate:    1000,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := c.KeepAlive(context.Background()); err != nil {
			t.Fatalf("KeepAlive: %v", err)
		}
		if len(seenAuth) == 0 || seenAuth[0] != "tok-raw-123" {
			t.Fatalf("Authorization headers = %v, want [tok-raw-123]", seenAuth)
		}
		if c.Account() != "hunter@example.com" {
			t.Fatalf("Account() = %q, want hunter@example.com", c.Account())
		}
	})

	t.Run("Cookie string seeds base and web in jar and refreshes accessToken", func(t *testing.T) {
		seenAuth = nil
		jarPath := filepath.Join(t.TempDir(), "jar.json")
		u, _ := url.Parse(srv.URL)
		jar, err := sessionjar.Open(jarPath, u.Hostname())
		if err != nil {
			t.Fatalf("sessionjar.Open: %v", err)
		}
		c, err := New(Options{
			BaseURL: srv.URL,
			WebURL:  srv.URL,
			Token:   "Cookie: refreshToken=ref-abc-999; theme=dark",
			Jar:     jar,
			Rate:    1000,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if !c.hasRefreshCookie() {
			t.Fatal("expected refresh cookie seeded into jar")
		}
		if err := c.KeepAlive(context.Background()); err != nil {
			t.Fatalf("KeepAlive: %v", err)
		}
		if c.currentToken() != "tok-raw-123" {
			t.Fatalf("currentToken = %q, want tok-raw-123", c.currentToken())
		}

		// Reopen jar on restart: synthetic cyberbay_token must survive.
		jar2, err := sessionjar.Open(jarPath, u.Hostname())
		if err != nil {
			t.Fatalf("reopen sessionjar: %v", err)
		}
		c2, err := New(Options{
			BaseURL: srv.URL,
			WebURL:  srv.URL,
			Jar:     jar2,
			Rate:    1000,
		})
		if err != nil {
			t.Fatalf("New c2: %v", err)
		}
		if c2.currentToken() != "tok-raw-123" {
			t.Fatalf("reloaded currentToken = %q, want tok-raw-123", c2.currentToken())
		}
	})
}

func TestAuth401RenewsViaRefreshCookie(t *testing.T) {
	var refreshCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/userservice/refresh":
			refreshCalls.Add(1)
			_, _ = w.Write([]byte(`{"accessToken":"tok-fresh-456","tokenExpiresIn":3600}`))
		case "/bountyservice/bounty":
			if r.Header.Get("Authorization") != "tok-fresh-456" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"AUTH_UNAUTHORIZED","paths":["headers.authorization"]}`))
				return
			}
			_, _ = w.Write([]byte(`{"hits":[],"total":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "Cookie: refreshToken=ref-live; cyberbay_token=tok-stale-000",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	listing, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms after 401 renew: %v", err)
	}
	if !listing.Complete {
		t.Fatal("expected Complete listing after 401 renew")
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refreshCalls = %d, want 1", refreshCalls.Load())
	}
	if c.currentToken() != "tok-fresh-456" {
		t.Fatalf("currentToken = %q, want tok-fresh-456", c.currentToken())
	}
}

func TestDirectSignInPhoneSplitAnd2FA(t *testing.T) {
	const totpSecret = "JBSWY3DPEHPK3PXP"
	fixedNow := time.Date(2026, 2, 20, 12, 0, 10, 0, time.UTC)
	wantOTP, err := totp.Code(totpSecret, fixedNow)
	if err != nil {
		t.Fatalf("totp.Code: %v", err)
	}

	var signinBodies []signInReq
	var otpHeaders []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/signin/researcher":
			if got := r.Header.Get("Origin"); got == "" {
				t.Errorf("signin missing Origin header")
			}
			if got := r.Header.Get("Referer"); got == "" {
				t.Errorf("signin missing Referer header")
			}
			var body signInReq
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatalf("decode signin body: %v", err)
			}
			signinBodies = append(signinBodies, body)
			otp := r.Header.Get("data-otp")
			otpHeaders = append(otpHeaders, otp)
			if otp == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"AUTH_FORCE_VERIFY_2FA"}`))
				return
			}
			if otp != wantOTP {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"message":"AUTH_INVALID_OTP"}`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "refreshToken", Value: "ref-2fa", Path: "/"})
			_, _ = w.Write([]byte(`{"accessToken":"tok-2fa-ok","tokenExpiresIn":3600}`))
		case "/userservice/account/info":
			if r.Header.Get("Authorization") != "tok-2fa-ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL:    srv.URL,
		WebURL:     srv.URL,
		Email:      "+66-812345678",
		Password:   "correct-horse-battery",
		TOTPSecret: totpSecret,
		Rate:       1000,
		Now:        func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatalf("KeepAlive: %v", err)
	}
	if len(signinBodies) != 2 {
		t.Fatalf("signin attempts = %d, want 2", len(signinBodies))
	}
	if signinBodies[0].PhoneCountryCode != "66" || signinBodies[0].LoginID != "812345678" {
		t.Fatalf("split phone login = %+v, want cc=66 loginId=812345678", signinBodies[0])
	}
	if otpHeaders[0] != "" || otpHeaders[1] != wantOTP {
		t.Fatalf("data-otp headers = %v, want ['', %q]", otpHeaders, wantOTP)
	}
	if creds := c.Credentials(); len(creds) != 1 || creds[0].Name != "Website login" || creds[0].LastOK == nil {
		t.Fatalf("Credentials() = %+v, want accepted Website login", creds)
	}
}

func TestListProgramsPaginationAndPartialFailure(t *testing.T) {
	var failOffset15 atomic.Bool
	var seenLimits []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/bountyservice/bounty":
			q := r.URL.Query()
			seenLimits = append(seenLimits, q.Get("limit"))
			if q.Get("limit") != "15" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"ARGUMENT_INVALID","paths":["search.limit"]}`))
				return
			}
			if q.Get("types") == "invited" {
				_, _ = w.Write(mustReadFixture(t, "bounty_invited.json"))
				return
			}
			switch q.Get("offset") {
			case "0":
				_, _ = w.Write(mustReadFixture(t, "bounty_list_page1.json"))
			case "15":
				if failOffset15.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"message":"INTERNAL_ERROR"}`))
					return
				}
				_, _ = w.Write(mustReadFixture(t, "bounty_list_page2.json"))
			default:
				_, _ = w.Write([]byte(`{"hits":[],"total":16}`))
			}
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-list",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Shorten retry delays on the HTTP client for the 500 partial-listing test.
	c.http = httpclient.New(httpclient.Options{
		RatePerSecond: 1000,
		Burst:         4,
		MaxAttempts:   2,
		BaseBackoff:   time.Millisecond,
		Jar:           c.jar,
		Sleep:         func(context.Context, time.Duration) error { return nil },
	})

	listing, err := c.ListPrograms(context.Background())
	if err != nil {
		t.Fatalf("ListPrograms: %v", err)
	}
	if !listing.Complete {
		t.Fatal("expected Complete=true")
	}
	if len(listing.Programs) != 18 {
		t.Fatalf("len(Programs) = %d, want 18 (16 general + 2 invited)", len(listing.Programs))
	}
	for _, lim := range seenLimits {
		if lim != "15" {
			t.Fatalf("saw limit=%q, must always be 15", lim)
		}
	}

	byHandle := map[string]platform.Program{}
	for _, p := range listing.Programs {
		byHandle[p.Handle] = p
	}

	alpha := byHandle["bounty-alpha-001"]
	if alpha.Name != "Acme Corp \u2014 Web & API Bug Bounty" {
		t.Fatalf("alpha.Name = %q", alpha.Name)
	}
	if alpha.URL != srv.URL+"/bounty/detail/bounty-alpha-001" {
		t.Fatalf("alpha.URL = %q", alpha.URL)
	}
	if alpha.Private || alpha.State != platform.StateOpen || !alpha.OffersBounty || alpha.Currency != "USD" {
		t.Fatalf("alpha flags = %+v", alpha)
	}
	if alpha.BountyMin == nil || *alpha.BountyMin != 100 || alpha.BountyMax == nil || *alpha.BountyMax != 5000 {
		t.Fatalf("alpha bounty range = %v..%v", alpha.BountyMin, alpha.BountyMax)
	}

	vdp := byHandle["bounty-vdp-002"]
	if vdp.State != platform.StatePaused || vdp.OffersBounty || vdp.BountyMax != nil {
		t.Fatalf("vdp = %+v, want paused VDP without bounty", vdp)
	}

	acad := byHandle["bounty-page1-015"]
	if acad.State != platform.StateClosed || acad.Private {
		t.Fatalf("academy = %+v, want closed non-private", acad)
	}

	locked := byHandle["bounty-locked-002"]
	if !locked.Private {
		t.Fatal("expected invited private bounty to have Private=true")
	}

	// Partial listing failure on page 2 must return page 1 items with Complete=false and error.
	failOffset15.Store(true)
	partial, err := c.ListPrograms(context.Background())
	if err == nil {
		t.Fatal("expected error when offset=15 fails")
	}
	if partial.Complete {
		t.Fatal("expected Complete=false on partial failure")
	}
	if len(partial.Programs) != 15 {
		t.Fatalf("partial len(Programs) = %d, want 15", len(partial.Programs))
	}
}

func TestFetchScopeDetailPaginationAndEnrollmentGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/bountyservice/bounty/bounty-alpha-001":
			switch r.URL.Query().Get("page") {
			case "2":
				_, _ = w.Write(mustReadFixture(t, "bounty_detail_page2.json"))
			default:
				_, _ = w.Write(mustReadFixture(t, "bounty_detail_page1.json"))
			}
		case "/bountyservice/bounty/bounty-alpha-001/instruction":
			_, _ = w.Write(mustReadFixture(t, "bounty_instruction.json"))
		case "/bountyservice/bounty/bounty-locked-002":
			_, _ = w.Write(mustReadFixture(t, "bounty_detail_locked.json"))
		case "/bountyservice/bounty/bounty-locked-002/instruction":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"BOUNTY_NO_INSTRUCTION"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-scope",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	entries, detail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "bounty-alpha-001"})
	if err != nil {
		t.Fatalf("FetchScopeDetail alpha: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("len(entries) = %d, want 3 across 2 pages", len(entries))
	}
	if entries[0].AssetType != scope.AssetWildcard || entries[0].Identifier != "*.acme.example.com" || entries[0].PlatformID != "site-001" {
		t.Fatalf("entry[0] = %+v", entries[0])
	}
	if entries[1].AssetType != scope.AssetAPI || entries[1].Identifier != "https://api.acme.example.com/v1" {
		t.Fatalf("entry[1] = %+v", entries[1])
	}
	if entries[2].AssetType != scope.AssetAndroid || entries[2].Identifier != "com.example.acme" {
		t.Fatalf("entry[2] = %+v", entries[2])
	}
	if len(detail.Rewards) != 1 || detail.Rewards[0].Critical.Max != 5000 {
		t.Fatalf("detail.Rewards = %+v", detail.Rewards)
	}
	if detail.Requirements == nil || !detail.Requirements.Terms || detail.Requirements.TermsAccepted == nil || !*detail.Requirements.TermsAccepted || detail.Requirements.Application {
		t.Fatalf("detail.Requirements = %+v", detail.Requirements)
	}
	if !strings.Contains(detail.Policy, "Acme builds cloud widgets.") || !strings.Contains(detail.Policy, "Do not run automated scanners") {
		t.Fatalf("detail.Policy missing expected sections: %q", detail.Policy)
	}

	// Enrollment gate: !enrolled && len(sites)==0 -> returns detail AND ErrScopeUnavailable.
	lockedEntries, lockedDetail, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "bounty-locked-002"})
	if !errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("locked err = %v, want ErrScopeUnavailable", err)
	}
	if len(lockedEntries) != 0 {
		t.Fatalf("locked entries = %d, want 0", len(lockedEntries))
	}
	if lockedDetail.Requirements == nil || !lockedDetail.Requirements.Terms || lockedDetail.Requirements.TermsAccepted == nil || *lockedDetail.Requirements.TermsAccepted {
		t.Fatalf("lockedDetail.Requirements = %+v, want TermsAccepted=false", lockedDetail.Requirements)
	}
	if !lockedDetail.Requirements.Cleared || lockedDetail.Requirements.Application {
		t.Fatalf("lockedDetail.Requirements = %+v, want Cleared=true Application=false (AUTO_ACCEPT)", lockedDetail.Requirements)
	}
}

func TestInvitesTermsAndStats(t *testing.T) {
	var participated []string
	var enrolledLocked atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case r.URL.Path == "/bountyservice/bounty" && r.URL.Query().Get("types") == "invited":
			_, _ = w.Write(mustReadFixture(t, "bounty_invited.json"))
		case r.URL.Path == "/bountyservice/bounty":
			if r.URL.Query().Get("offset") == "0" {
				_, _ = w.Write(mustReadFixture(t, "bounty_list_page1.json"))
			} else {
				_, _ = w.Write(mustReadFixture(t, "bounty_list_page2.json"))
			}
		case strings.HasSuffix(r.URL.Path, "/participate") && r.Method == http.MethodPost:
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/bountyservice/bounty/"), "/participate")
			participated = append(participated, id)
			enrolledLocked.Store(true)
			_, _ = w.Write([]byte(`{"enrolled":true}`))
		case r.URL.Path == "/bountyservice/bounty/bounty-uncached-999":
			_, _ = w.Write([]byte(`{
				"bountyId": "bounty-uncached-999",
				"description": "Uncached Direct Program",
				"type": "10",
				"status": "ACTIVE",
				"currency": "EUR",
				"amount": {"low":"50","medium":"200","high":"800","critical":"3000"},
				"sitesCount": "2",
				"enrolled": true,
				"entry": "AUTO_ACCEPT",
				"corporate": {"name":"Wayne Tech","websiteMain":"https://wayne.example.com","description":"Defense R&D"},
				"report": {"hunterCount": "9", "reportCount": "27", "paidBounty": "4200"}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-inv",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	invites, err := c.ListInvites(context.Background())
	if err != nil {
		t.Fatalf("ListInvites: %v", err)
	}
	if len(invites) != 1 || invites[0].Handle != "bounty-locked-002" {
		t.Fatalf("invites = %+v, want [bounty-locked-002]", invites)
	}

	if err := c.AcceptInvite(context.Background(), "bounty-locked-002"); err != nil {
		t.Fatalf("AcceptInvite: %v", err)
	}
	if err := c.AcceptTerms(context.Background(), "bounty-vdp-002"); err != nil {
		t.Fatalf("AcceptTerms: %v", err)
	}
	if len(participated) != 2 || participated[0] != "bounty-locked-002" || participated[1] != "bounty-vdp-002" {
		t.Fatalf("participated = %v", participated)
	}
	if m, ok := c.getMeta("bounty-locked-002"); !ok || !m.Enrolled {
		t.Fatalf("cached meta Enrolled = %v (ok=%v), want true", m.Enrolled, ok)
	}

	if _, err := c.ListPrograms(context.Background()); err != nil {
		t.Fatalf("ListPrograms before stats: %v", err)
	}

	gotStats := map[string]platform.ProgramStats{}
	err = c.FetchProgramStats(context.Background(), []string{"bounty-alpha-001", "bounty-uncached-999"}, func(covered []string, stats map[string]platform.ProgramStats) error {
		for k, v := range stats {
			gotStats[k] = v
		}
		return nil
	})
	if err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	alpha := gotStats["bounty-alpha-001"]
	if alpha.Hunters == nil || *alpha.Hunters != 42 || alpha.TotalReports == nil || *alpha.TotalReports != 128 || alpha.BountiesPaid == nil || *alpha.BountiesPaid != 25000 {
		t.Fatalf("alpha stats = %+v", alpha)
	}
	if alpha.Profile.Website != "https://acme.example.com" {
		t.Fatalf("alpha website = %q", alpha.Profile.Website)
	}
	uncached := gotStats["bounty-uncached-999"]
	if uncached.Currency != "EUR" || uncached.Hunters == nil || *uncached.Hunters != 9 || uncached.BountiesPaid == nil || *uncached.BountiesPaid != 4200 || uncached.Profile.Website != "https://wayne.example.com" {
		t.Fatalf("uncached stats = %+v", uncached)
	}

	// Fresh client with empty meta should auto-call ListPrograms during FetchProgramStats.
	cFresh, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-inv",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New cFresh: %v", err)
	}
	freshStats := map[string]platform.ProgramStats{}
	if err := cFresh.FetchProgramStats(context.Background(), []string{"bounty-alpha-001"}, func(_ []string, stats map[string]platform.ProgramStats) error {
		for k, v := range stats {
			freshStats[k] = v
		}
		return nil
	}); err != nil {
		t.Fatalf("cFresh.FetchProgramStats: %v", err)
	}
	if s, ok := freshStats["bounty-alpha-001"]; !ok || s.Hunters == nil || *s.Hunters != 42 {
		t.Fatalf("cFresh alpha stats = %+v (ok=%v)", s, ok)
	}
}

func TestFetchResearcherStats(t *testing.T) {
	var fx struct {
		Profile     json.RawMessage `json:"profile"`
		KYC         json.RawMessage `json:"kyc"`
		Summary     json.RawMessage `json:"summary"`
		Leaderboard json.RawMessage `json:"leaderboard"`
	}
	if err := json.Unmarshal(mustReadFixture(t, "researcher_stats.json"), &fx); err != nil {
		t.Fatalf("unmarshal researcher_stats.json: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/userservice/account/profile":
			_, _ = w.Write(fx.Profile)
		case "/userservice/kyc/status":
			_, _ = w.Write(fx.KYC)
		case "/rewardservice/summary/hunter":
			_, _ = w.Write(fx.Summary)
		case "/rewardservice/point/leaderboard-hunter":
			_, _ = w.Write(fx.Leaderboard)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-rs",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rs, err := c.FetchResearcherStats(context.Background())
	if err != nil {
		t.Fatalf("FetchResearcherStats: %v", err)
	}
	if rs.Username != "alex_hunter" || rs.DisplayName != "Alex Mercer" || rs.Country != "TH" {
		t.Fatalf("identity = %+v", rs)
	}
	if rs.Verified == nil || !*rs.Verified {
		t.Fatalf("Verified = %v, want true", rs.Verified)
	}
	if rs.ReportsCount == nil || *rs.ReportsCount != 14 {
		t.Fatalf("ReportsCount = %v, want 14", rs.ReportsCount)
	}
	if rs.AllTime.Reputation == nil || *rs.AllTime.Reputation != 1450 {
		t.Fatalf("AllTime.Reputation = %v, want 1450", rs.AllTime.Reputation)
	}
	if rs.AllTime.Rank == nil || *rs.AllTime.Rank != 7 || rs.Rank == nil || *rs.Rank != 7 {
		t.Fatalf("Rank = %v / %v, want 7", rs.AllTime.Rank, rs.Rank)
	}
}

func TestFetchReportsIncludeBodyFalseVsTrue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/bountyservice/reports":
			if r.URL.Query().Get("limit") != "15" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write(mustReadFixture(t, "reports_list.json"))
		case "/rewardservice/payment/transactions":
			_, _ = w.Write(mustReadFixture(t, "transactions.json"))
		case "/bountyservice/reports/rep-001/comments":
			_, _ = w.Write(mustReadFixture(t, "report_comments.json"))
		case "/bountyservice/reports/rep-002/comments":
			_, _ = w.Write([]byte(`[]`))
		case "/bountyservice/uniqueissues/ui-001":
			_, _ = w.Write(mustReadFixture(t, "unique_issue.json"))
		case "/bountyservice/uniqueissues/ui-002":
			_, _ = w.Write([]byte(`{"uniqueIssueId":"ui-002","description":"Stored XSS body","poc":"<script>alert(1)</script>","impact":"Session hijack"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-rep",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	t.Run("default IncludeBody=false omits writeups and skips internal notes", func(t *testing.T) {
		var saved []platform.Report
		complete, err := c.FetchReports(context.Background(), nil, 10, func(ctx context.Context, reports []platform.Report) error {
			saved = append(saved, reports...)
			return nil
		})
		if err != nil || !complete {
			t.Fatalf("FetchReports complete=%v err=%v", complete, err)
		}
		if len(saved) != 2 {
			t.Fatalf("len(saved) = %d, want 2", len(saved))
		}
		r1 := saved[0]
		if r1.Key != "rep-001" || r1.WaitingOn != "you" || r1.State != platform.ReportTriaged {
			t.Fatalf("r1 = %+v", r1)
		}
		if r1.Body != "" || r1.PoC != "" || r1.Impact != "" || r1.BodySynced {
			t.Fatalf("expected Body/PoC/Impact empty and BodySynced=false when IncludeBody=false; got %+v", r1)
		}
		if len(r1.Events) != 3 {
			t.Fatalf("len(r1.Events) = %d, want 3 (internal note must be skipped)", len(r1.Events))
		}
		if r1.Events[0].AuthorRole != platform.EventRoleTriage ||
			r1.Events[1].Kind != platform.EventCommentYou || r1.Events[1].AuthorRole != platform.EventRoleYou ||
			r1.Events[2].AuthorRole != platform.EventRoleProgram {
			t.Fatalf("unexpected event roles: %+v", r1.Events)
		}
		if r1.Events[0].Body == "" {
			t.Fatal("expected comment body when IncludeComments defaults to true")
		}

		r2 := saved[1]
		if r2.Key != "rep-002" || r2.State != platform.ReportResolved || len(r2.Payments) != 1 || r2.Payments[0].Amount != 800 {
			t.Fatalf("r2 = %+v", r2)
		}
	})

	t.Run("IncludeBody=true populates Body/PoC/Impact/BodySynced and respects IncludeComments=false", func(t *testing.T) {
		ctx := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
			IncludeBody:     true,
			IncludeComments: false,
		})
		var saved []platform.Report
		complete, err := c.FetchReports(ctx, nil, 10, func(ctx context.Context, reports []platform.Report) error {
			saved = append(saved, reports...)
			return nil
		})
		if err != nil || !complete {
			t.Fatalf("FetchReports complete=%v err=%v", complete, err)
		}
		r1 := saved[0]
		if !r1.BodySynced || !strings.Contains(r1.Body, "Invoice IDs") || !strings.Contains(r1.PoC, "GET /api/v1/invoices/1002") || !strings.Contains(r1.Impact, "Cross-tenant") {
			t.Fatalf("expected Body/PoC/Impact/BodySynced populated, got body=%q poc=%q impact=%q synced=%v", r1.Body, r1.PoC, r1.Impact, r1.BodySynced)
		}
		for _, ev := range r1.Events {
			if ev.Body != "" {
				t.Fatalf("expected empty event body when IncludeComments=false, got %q", ev.Body)
			}
		}
	})
}

func TestBrowserSignInRollbackAndSignInNowWithoutHost(t *testing.T) {
	cNoHost, err := New(Options{
		Email:    "hunter@example.com",
		Password: "pw",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := cNoHost.SignInNow(context.Background()); !errors.Is(err, platform.ErrNoWebLogin) {
		t.Fatalf("SignInNow without WebHost = %v, want ErrNoWebLogin", err)
	}

	jarPath := filepath.Join(t.TempDir(), "jar.json")
	jar, err := sessionjar.Open(jarPath, "api.cyberbay.tech", "community.cyberbay.tech")
	if err != nil {
		t.Fatalf("sessionjar.Open: %v", err)
	}
	c, err := New(Options{
		Email:      "hunter@example.com",
		Password:   "pw",
		Jar:        jar,
		LoginState: filepath.Join(t.TempDir(), "login.json"),
		WebHost:    &weblogin.Host{},
		Token:      "Cookie: refreshToken=live-refresh; cyberbay_token=live-access",
		Rate:       1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	c.browserLoginFn = func(ctx context.Context) error {
		c.seedToken("")
		return errors.New("simulated browser timeout")
	}

	c.authMu.Lock()
	err = c.browserSignInLocked(context.Background())
	c.authMu.Unlock()
	if err == nil {
		t.Fatal("expected browserSignInLocked to fail")
	}
	if c.currentToken() != "live-access" || !c.hasRefreshCookie() {
		t.Fatalf("expected Checkpoint/Rollback to preserve live session; token=%q hasRefresh=%v", c.currentToken(), c.hasRefreshCookie())
	}
}

func TestDirectSignInCaptchaFallsBackToBrowserLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/signin/researcher":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"AUTH_RECAPTCHA_REQUIRED"}`))
		case "/userservice/refresh":
			if got := r.Header.Get("Origin"); got == "" {
				t.Errorf("refresh missing Origin header")
			}
			if got := r.Header.Get("Referer"); got == "" {
				t.Errorf("refresh missing Referer header")
			}
			ck, err := r.Cookie("refreshToken")
			if err != nil || ck.Value != "browser-refresh" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"accessToken":"tok-from-browser","tokenExpiresIn":3600}`))
		case "/userservice/account/info":
			if r.Header.Get("Authorization") != "tok-from-browser" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL:    srv.URL,
		WebURL:     srv.URL,
		Email:      "hunter@example.com",
		Password:   "pw",
		LoginState: filepath.Join(t.TempDir(), "login.json"),
		WebHost:    &weblogin.Host{},
		Rate:       1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var browserCalled bool
	c.browserLoginFn = func(ctx context.Context) error {
		browserCalled = true
		c.seedCookies([]*http.Cookie{{Name: "refreshToken", Value: "browser-refresh", Path: "/"}})
		return nil
	}

	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatalf("KeepAlive with browser fallback: %v", err)
	}
	if !browserCalled {
		t.Fatal("expected browserLoginFn fallback when direct signin requires reCAPTCHA")
	}
	if c.currentToken() != "tok-from-browser" {
		t.Fatalf("currentToken = %q, want tok-from-browser", c.currentToken())
	}
}

func TestFlexIntAndFlexFloat(t *testing.T) {
	type sample struct {
		I flexInt    `json:"i"`
		F flexFloat  `json:"f"`
		P *flexInt   `json:"p"`
		Q *flexFloat `json:"q"`
	}

	tests := []struct {
		name    string
		raw     string
		wantI   int
		wantF   float64
		wantPN  bool
		wantP   int
		wantQN  bool
		wantQ   float64
		wantErr bool
	}{
		{
			name:  "numbers",
			raw:   `{"i":42,"f":123.5,"p":7,"q":7.5}`,
			wantI: 42, wantF: 123.5, wantPN: true, wantP: 7, wantQN: true, wantQ: 7.5,
		},
		{
			name:  "strings with commas and decimals",
			raw:   `{"i":"1,250","f":"2,500.75","p":"14","q":"8.5"}`,
			wantI: 1250, wantF: 2500.75, wantPN: true, wantP: 14, wantQN: true, wantQ: 8.5,
		},
		{
			name:  "empty strings and nulls",
			raw:   `{"i":"","f":"","p":null,"q":null}`,
			wantI: 0, wantF: 0, wantPN: false, wantQN: false,
		},
		{
			name:  "integral float for flexInt",
			raw:   `{"i":"12.0","f":0}`,
			wantI: 12, wantF: 0,
		},
		{
			name:    "invalid int string",
			raw:     `{"i":"not-a-number"}`,
			wantErr: true,
		},
		{
			name:    "non-integral float for flexInt",
			raw:     `{"i":"12.5"}`,
			wantErr: true,
		},
		{
			name:    "invalid float string",
			raw:     `{"f":"nope"}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got sample
			err := json.Unmarshal([]byte(tc.raw), &got)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got %+v", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Unmarshal(%s): %v", tc.raw, err)
			}
			if got.I.Int() != tc.wantI || got.F.Float64() != tc.wantF {
				t.Fatalf("got I=%d F=%v, want I=%d F=%v", got.I.Int(), got.F.Float64(), tc.wantI, tc.wantF)
			}
			if tc.wantPN && (got.P == nil || got.P.Int() != tc.wantP) {
				t.Fatalf("got P=%v, want %d", got.P, tc.wantP)
			}
			if !tc.wantPN && got.P != nil {
				t.Fatalf("got P=%v, want nil", got.P)
			}
			if tc.wantQN && (got.Q == nil || got.Q.Float64() != tc.wantQ) {
				t.Fatalf("got Q=%v, want %v", got.Q, tc.wantQ)
			}
			if !tc.wantQN && got.Q != nil {
				t.Fatalf("got Q=%v, want nil", got.Q)
			}
		})
	}
}

func TestListProgramsMalformedHitReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/bountyservice/bounty":
			_, _ = w.Write([]byte(`{
				"hits": [
					{
						"bountyId": "bounty-broken-001",
						"description": "Broken Hit",
						"type": 10,
						"sitesCount": "not-an-int"
					}
				],
				"total": 1
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-malformed",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	listing, err := c.ListPrograms(context.Background())
	if err == nil {
		t.Fatalf("expected error for malformed hit JSON, got listing=%+v", listing)
	}
	if listing.Complete {
		t.Fatal("expected Complete=false when hit unmarshal fails")
	}
	if len(listing.Programs) != 0 {
		t.Fatalf("len(Programs) = %d, want 0", len(listing.Programs))
	}
}

func TestKeepAliveSkipsHTTPWhenTokenOnlyExpired(t *testing.T) {
	var accountHits atomic.Int32
	var refreshHits atomic.Int32
	var tokenValid atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			accountHits.Add(1)
			if tokenValid.Load() && r.Header.Get("Authorization") == "tok-fresh" {
				_, _ = w.Write(mustReadFixture(t, "account_info.json"))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"AUTH_UNAUTHORIZED"}`))
		case "/userservice/refresh":
			refreshHits.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"AUTH_UNAUTHORIZED"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		WebURL:  srv.URL,
		Token:   "tok-expired",
		Rate:    1000,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// First KeepAlive hits /userservice/account/info and records tokenExpired.
	if err := c.KeepAlive(context.Background()); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("first KeepAlive err = %v, want ErrSessionExpired", err)
	}
	if accountHits.Load() != 1 {
		t.Fatalf("accountHits after first KeepAlive = %d, want 1", accountHits.Load())
	}

	// Subsequent KeepAlive calls must idle cleanly with zero HTTP requests.
	accountHits.Store(0)
	refreshHits.Store(0)
	for range 3 {
		if err := c.KeepAlive(context.Background()); err != nil {
			t.Fatalf("idle KeepAlive err = %v, want nil", err)
		}
	}
	if accountHits.Load() != 0 || refreshHits.Load() != 0 {
		t.Fatalf("idle KeepAlive hammered API: accountHits=%d refreshHits=%d", accountHits.Load(), refreshHits.Load())
	}

	// ListPrograms and ensureSession must still return ErrSessionExpired on poll.
	if _, err := c.ListPrograms(context.Background()); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("ListPrograms err = %v, want ErrSessionExpired", err)
	}
	if err := c.ensureSession(context.Background()); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("ensureSession err = %v, want ErrSessionExpired", err)
	}

	// Seeding a fresh token clears tokenExpired so KeepAlive resumes validating.
	tokenValid.Store(true)
	c.seedToken("tok-fresh")
	accountHits.Store(0)
	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatalf("KeepAlive after fresh token err = %v, want nil", err)
	}
	if accountHits.Load() != 1 {
		t.Fatalf("accountHits after fresh token = %d, want 1", accountHits.Load())
	}
}

func TestUntriagedReportSubmittedSeverityFallback(t *testing.T) {
	c, err := New(Options{Token: "tok", Rate: 1000})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	rNew := c.convertReport(reportItemJSON{
		ReportID:          "rep-new",
		Title:             "Untriaged report",
		Status:            "NEW",
		Severity:          "",
		SubmittedSeverity: "MEDIUM",
		SubmittedAt8601:   "2026-10-15T10:00:00Z",
		UpdatedAt8601:     "2026-10-15T10:00:00Z",
	}, nil, true)
	if rNew.State != platform.ReportNew || rNew.Severity != platform.SeverityMedium ||
		rNew.SubmittedSeverity != platform.SeverityMedium || rNew.SeverityChanged {
		t.Errorf("untriaged new report = %+v, want State=new Severity=medium SubmittedSeverity=medium SeverityChanged=false", rNew)
	}

	rNA := c.convertReport(reportItemJSON{
		ReportID:          "rep-na",
		Title:             "Closed N/A report",
		Status:            "NOT_APPLICABLE",
		Severity:          "",
		SubmittedSeverity: "MEDIUM",
		SubmittedAt8601:   "2026-10-14T10:00:00Z",
		UpdatedAt8601:     "2026-10-14T12:00:00Z",
	}, nil, true)
	if rNA.State != platform.ReportNotApplicable || rNA.Severity != "" ||
		rNA.SubmittedSeverity != platform.SeverityMedium || rNA.SeverityChanged {
		t.Errorf("closed not_applicable report = %+v, want State=not_applicable Severity=\"\" SubmittedSeverity=medium SeverityChanged=false", rNA)
	}
}
