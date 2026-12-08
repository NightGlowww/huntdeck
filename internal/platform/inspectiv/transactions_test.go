package inspectiv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestFetchReportsWithTransactionsEnrichment(t *testing.T) {
	var detailCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/threads/") || (strings.HasPrefix(r.URL.Path, "/submissions/") && r.URL.Path != "/submissions/list/") {
			detailCalls.Add(1)
		}
		switch r.URL.Path {
		case "/accounts/user":
			_, _ = w.Write(readFixture(t, "user.json"))
		case "/accounts/profile/":
			_, _ = w.Write(readFixture(t, "profile.json"))
		case "/submissions/list/":
			_, _ = w.Write([]byte(`{
				"next": null,
				"count": 4,
				"total_pages": 1,
				"results": [
					{"uuid":"sub-direct","title":"Stored XSS","priority":1,"priority_display":"High","status":3,"status_display":"Closed","resolution":2,"resolution_display":"Accepted","payout":500,"payout_display":"$500","bounty_status":"paid","date_created":"2026-11-01T10:00:00Z","program":{"uuid":"prog-a","title":"Acme App"}},
					{"uuid":"sub-unique-title","title":"Unique SSRF","priority":0,"priority_display":"Critical","status":2,"status_display":"In review","resolution":2,"resolution_display":"Accepted","payout":0,"bounty_status":"pending","date_created":"2026-11-10T10:00:00Z","program":{"uuid":"prog-a","title":"Acme App"}},
					{"uuid":"sub-dup-1","title":"Repeated IDOR","priority":2,"priority_display":"Medium","status":3,"status_display":"Closed","resolution":2,"resolution_display":"Accepted","payout":250,"bounty_status":"paid","date_created":"2026-11-11T10:00:00Z","program":{"uuid":"prog-b","title":"Beta App"}},
					{"uuid":"sub-dup-2","title":"Repeated IDOR","priority":2,"priority_display":"Medium","status":3,"status_display":"Closed","resolution":2,"resolution_display":"Accepted","payout":250,"bounty_status":"paid","date_created":"2026-11-12T10:00:00Z","program":{"uuid":"prog-b","title":"Beta App"}}
				]
			}`))
		case "/transactions/list/":
			_, _ = w.Write([]byte(`{
				"next": null,
				"total_pages": 1,
				"results": [
					{"uuid":"txn-1","submission":{"uuid":"sub-direct","title":"Stored XSS"},"program":{"uuid":"prog-a","title":"Acme App"},"title":"Stored XSS","amount":500,"status":"paid","status_display":"Paid","date_created":"2026-11-02T12:00:00Z","date_paid":"2026-11-05T15:30:00Z"},
					{"uuid":"txn-ambig","program":{"uuid":"prog-b","title":"Beta App"},"title":"Repeated IDOR","amount":250,"status":"paid","date_created":"2026-11-13T09:00:00Z","date_paid":"2026-11-14T09:00:00Z"}
				]
			}`))
		case "/transactions/researcher-pending/":
			_, _ = w.Write([]byte(`{
				"next": null,
				"results": [
					{"uuid":"txn-pending","program":{"uuid":"prog-a","title":"Acme App"},"title":"Unique SSRF","amount":1200,"status":"pending","status_display":"Pending","date_created":"2026-11-15T08:00:00Z"}
				]
			}`))
		case "/submissions/sub-direct/":
			_, _ = w.Write([]byte(`{"thread":"thr-direct","description":"WRITE-UP THAT MUST NEVER BE STORED"}`))
		case "/threads/thr-direct/":
			_, _ = w.Write([]byte(`[{"uuid":"m1","message":"Paid via txn-1","date_created":"2026-11-05T15:30:00Z","author":{"username":"acme_owner","role":"program"}}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "0123456789abcdef0123456789abcdef01234567"})

	// maxDetails=0 enriches transactions without making any detail/thread calls.
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), nil, 0, func(_ context.Context, batch []platform.Report) error {
		got = append(got, batch...)
		return nil
	})
	if err != nil || !complete {
		t.Fatalf("FetchReports(maxDetails=0) = (complete=%v, err=%v)", complete, err)
	}
	if detailCalls.Load() != 0 {
		t.Fatalf("detailCalls with maxDetails=0 = %d, want 0", detailCalls.Load())
	}

	byKey := map[string]platform.Report{}
	for _, r := range got {
		byKey[r.Key] = r
		if r.Detailed {
			t.Fatalf("expected Detailed=false when maxDetails=0 for %s", r.Key)
		}
	}

	direct := byKey["sub-direct"]
	if len(direct.Payments) != 1 || direct.Payments[0].Ref != "txn-1" || direct.Payments[0].Status != "Paid" {
		t.Fatalf("direct payments = %+v", direct.Payments)
	}
	if direct.Payments[0].PaidAt == nil || !direct.Payments[0].PaidAt.Equal(time.Date(2026, 11, 5, 15, 30, 0, 0, time.UTC)) {
		t.Fatalf("direct PaidAt = %v", direct.Payments[0].PaidAt)
	}

	uniq := byKey["sub-unique-title"]
	if len(uniq.Payments) != 1 || uniq.Payments[0].Ref != "txn-pending" || uniq.Payments[0].Amount != 1200 || uniq.Payments[0].PaidAt != nil {
		t.Fatalf("unique-title payments = %+v", uniq.Payments)
	}

	// Ambiguous duplicate titles must not be attributed to txn-ambig.
	if len(byKey["sub-dup-1"].Payments) != 1 || byKey["sub-dup-1"].Payments[0].Ref == "txn-ambig" {
		t.Fatalf("ambiguous title was misattributed: %+v", byKey["sub-dup-1"].Payments)
	}

	// Now run with maxDetails=10: sub-direct fetches thread comment while preserving transaction enrichment.
	got = nil
	complete, err = c.FetchReports(context.Background(), nil, 10, func(_ context.Context, batch []platform.Report) error {
		got = append(got, batch...)
		return nil
	})
	if err != nil || !complete {
		t.Fatalf("FetchReports(maxDetails=10) = (complete=%v, err=%v)", complete, err)
	}
	for _, r := range got {
		if r.Key == "sub-direct" {
			if !r.Detailed || len(r.Events) != 1 || r.Events[0].Body != "Paid via txn-1" || r.Events[0].Author != "acme_owner" {
				t.Fatalf("sub-direct with comments = %+v", r)
			}
		}
	}
}

func TestFetchProgramStatsProfileAndFacts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/accounts/user":
			_, _ = w.Write(readFixture(t, "user.json"))
		case "/accounts/profile/":
			_, _ = w.Write(readFixture(t, "profile.json"))
		case "/programs/all/":
			_, _ = w.Write(readFixture(t, "programs_all.json"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "0123456789abcdef0123456789abcdef01234567"})
	if _, err := c.ListPrograms(context.Background()); err != nil {
		t.Fatal(err)
	}

	got := map[string]platform.ProgramStats{}
	err := c.FetchProgramStats(context.Background(), []string{"p1A2b3C4d5E6f7G8h9I0j1"}, func(_ []string, s map[string]platform.ProgramStats) error {
		for k, v := range s {
			got[k] = v
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st := got["p1A2b3C4d5E6f7G8h9I0j1"]
	if st.Profile.Introduction == "" {
		t.Errorf("expected non-empty Profile.Introduction, got %+v", st.Profile)
	}
	if st.Facts == nil || st.Facts.StartedAt == nil || st.Facts.OffersBounty == nil || !*st.Facts.OffersBounty {
		t.Errorf("expected populated Facts, got %+v", st.Facts)
	}
}

func TestInspectivSessionVerifyTTLCache(t *testing.T) {
	var (
		userHits atomic.Int32
		force401 atomic.Bool
		now      = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
		nowMu    sync.Mutex
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/accounts/user":
			userHits.Add(1)
			_, _ = w.Write(readFixture(t, "user.json"))
		case "/accounts/profile/":
			_, _ = w.Write(readFixture(t, "profile.json"))
		case "/programs/all/":
			if force401.Load() {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(readFixture(t, "programs_all.json"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{
		BaseURL: srv.URL,
		Token:   "0123456789abcdef0123456789abcdef01234567",
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	})

	for i := 0; i < 3; i++ {
		if err := c.ensureSession(context.Background()); err != nil {
			t.Fatalf("ensureSession #%d: %v", i+1, err)
		}
	}
	if got := userHits.Load(); got != 1 {
		t.Fatalf("/accounts/user hits within TTL = %d, want 1", got)
	}

	nowMu.Lock()
	now = now.Add(sessionVerifyTTL + time.Second)
	nowMu.Unlock()
	if err := c.ensureSession(context.Background()); err != nil {
		t.Fatalf("ensureSession after TTL: %v", err)
	}
	if got := userHits.Load(); got != 2 {
		t.Fatalf("/accounts/user hits after TTL = %d, want 2", got)
	}

	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatalf("KeepAlive: %v", err)
	}
	if got := userHits.Load(); got != 3 {
		t.Fatalf("/accounts/user hits after KeepAlive = %d, want 3", got)
	}

	// HTTP 401 must clear the verified session cache immediately.
	force401.Store(true)
	var tmp any
	if err := c.getJSON(context.Background(), "/programs/all/", &tmp); err == nil {
		t.Fatal("expected 401 error")
	}
	force401.Store(false)
	if err := c.ensureSession(context.Background()); err != nil {
		t.Fatalf("ensureSession after 401: %v", err)
	}
	if got := userHits.Load(); got != 4 {
		t.Fatalf("/accounts/user hits after 401 invalidation = %d, want 4", got)
	}
}

func TestFetchReportsWithBodyAndCommentsOptions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/accounts/user":
			_, _ = w.Write(readFixture(t, "user.json"))
		case "/transactions/list/", "/transactions/researcher-pending/":
			_, _ = w.Write([]byte(`{"next":null,"total_pages":1,"results":[]}`))
		case "/submissions/list/":
			_, _ = w.Write([]byte(`{"next":null,"total_pages":1,"results":[{
				"uuid":"sub-w1","title":"XSS in comment","priority":3,"priority_display":"Medium",
				"status":2,"status_display":"Triaged","date_created":"2026-10-01T10:00:00Z",
				"program":{"uuid":"prog-1","title":"Acme"}
			}]}`))
		case "/submissions/sub-w1/":
			_, _ = w.Write([]byte(`{
				"description":"XSS in profile bio",
				"proof_of_concept":"<svg onload=alert(1)>",
				"impact":"Session hijack",
				"comments":[{"uuid":"c-1","message":"Confirmed","created_at":"2026-10-02T10:00:00Z","author_role":"triage","author":{"username":"triager"}}]
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "0123456789abcdef0123456789abcdef01234567"})
	var def []platform.Report
	if _, err := c.FetchReports(context.Background(), nil, 10, func(_ context.Context, batch []platform.Report) error {
		def = append(def, batch...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(def) != 1 || def[0].Body != "" || def[0].BodySynced {
		t.Fatalf("default sync stored write-up: %+v", def)
	}

	ctx := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: false,
	})
	var optIn []platform.Report
	if _, err := c.FetchReports(ctx, nil, 10, func(_ context.Context, batch []platform.Report) error {
		optIn = append(optIn, batch...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(optIn) != 1 {
		t.Fatalf("got %d reports, want 1", len(optIn))
	}
	r := optIn[0]
	if !r.BodySynced || r.Body != "XSS in profile bio" || r.PoC != "<svg onload=alert(1)>" || r.Impact != "Session hijack" {
		t.Fatalf("unexpected write-up: %+v", r)
	}
	if len(r.Events) != 1 || r.Events[0].Body != "" {
		t.Fatalf("expected comment body omitted when IncludeComments=false: %+v", r.Events)
	}
}
