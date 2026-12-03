package vulbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestSessionVerifyTTLCacheAndInvalidation(t *testing.T) {
	var (
		mu          sync.Mutex
		now         = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
		basicHits   atomic.Int32
		detailCalls atomic.Int32
		force401    atomic.Bool
	)
	jwt := makeTestJWT(t, now.Add(2*time.Hour).Unix())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/web/account/basic-info":
			basicHits.Add(1)
			_, _ = w.Write(readFixture(t, "basic_info_ok.json"))
		case "/hacker/project/detail":
			detailCalls.Add(1)
			if force401.Load() {
				_, _ = w.Write([]byte(`{"code":401004,"msg":"session expired"}`))
				return
			}
			_, _ = w.Write(readFixture(t, "detail_joined.json"))
		case "/hacker/project/detail/assets":
			_, _ = w.Write(readFixture(t, "detail_assets.json"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, Options{BaseURL: srv.URL, Session: jwt, AutoJoin: true})
	c.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	prog := platform.Program{Handle: "10001", State: platform.StateOpen}
	for i := 0; i < 3; i++ {
		if _, _, err := c.FetchScopeDetail(context.Background(), prog); err != nil {
			t.Fatalf("FetchScopeDetail #%d: %v", i+1, err)
		}
	}
	if got := basicHits.Load(); got != 1 {
		t.Fatalf("/web/account/basic-info hits within TTL = %d, want 1", got)
	}

	// Advance past sessionVerifyTTL -> must re-verify once.
	mu.Lock()
	now = now.Add(sessionVerifyTTL + time.Second)
	mu.Unlock()
	if err := c.ensureSession(context.Background()); err != nil {
		t.Fatalf("ensureSession after TTL: %v", err)
	}
	if got := basicHits.Load(); got != 2 {
		t.Fatalf("/web/account/basic-info hits after TTL = %d, want 2", got)
	}

	// KeepAlive must bypass TTL cache and verify live.
	if err := c.KeepAlive(context.Background()); err != nil {
		t.Fatalf("KeepAlive: %v", err)
	}
	if got := basicHits.Load(); got != 3 {
		t.Fatalf("/web/account/basic-info hits after KeepAlive = %d, want 3", got)
	}

	// An API auth rejection (401004) must clear sessionVerifiedAt immediately.
	force401.Store(true)
	if _, err := c.fetchProjectDetail(context.Background(), 10001); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired on 401004, got %v", err)
	}
	force401.Store(false)
	if err := c.ensureSession(context.Background()); err != nil {
		t.Fatalf("ensureSession after 401004: %v", err)
	}
	if got := basicHits.Load(); got != 4 {
		t.Fatalf("/web/account/basic-info hits after 401004 invalidation = %d, want 4", got)
	}
}

func TestClosedUnjoinedProjectSkipsDetailAndAutoJoinAndReusesCache(t *testing.T) {
	var (
		joinCalls   atomic.Int32
		totalCalls  atomic.Int32
		detail5002  atomic.Int32
		detail5001  atomic.Int32
		closedCalls atomic.Int32
	)
	jwt := makeTestJWT(t, time.Now().Add(2*time.Hour).Unix())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/web/account/basic-info":
			_, _ = w.Write(readFixture(t, "basic_info_ok.json"))
		case "/hacker/project/mine/list":
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"current_page":1,"last_page":1,"per_page":50,"total":2,"data":[
				{"id":5001,"task_title":"Closed Unjoined","type":1,"status":3,"is_joined":0,"is_invited":false},
				{"id":5002,"task_title":"Open Joined","type":1,"status":0,"is_joined":1,"is_invited":false}
			]}}`))
		case "/hacker/project/projects", "/web/project/enterprise/src":
			_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"current_page":1,"last_page":1,"per_page":50,"total":0,"data":[]}}`))
		case "/hacker/project/detail":
			switch r.URL.Query().Get("id") {
			case "5001":
				detail5001.Add(1)
				_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"id":5001,"task_title":"Closed Unjoined","status":3,"is_joined":0,"hideProjectInfo":true}}`))
			case "5002":
				detail5002.Add(1)
				_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"id":5002,"task_title":"Open Joined","task_firm":"<p>Open Corp</p>","task_range":"<p>*.example.com</p>","status":0,"hall_status":2,"is_joined":1,"hideProjectInfo":false,"reward_num":[{"date":"2026-10","data":[{"grade_name":"Web","low_min":100,"low_max":200}]}]}}`))
			case "5003":
				closedCalls.Add(1)
				_, _ = w.Write([]byte(`{"code":200,"msg":"ok","data":{"id":5003,"task_title":"Closed In Detail","status":3,"archived":true,"is_joined":0,"hideProjectInfo":true,"need_sign_agreement":true}}`))
			default:
				http.NotFound(w, r)
			}
		case "/hacker/project/detail/assets":
			_, _ = w.Write(readFixture(t, "detail_assets.json"))
		case "/hacker/project/join/info", "/hacker/project/join", "/hacker/project/mine/sign-agreement", "/hacker/project/invite":
			joinCalls.Add(1)
			http.Error(w, "must not join non-open project", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, Options{BaseURL: srv.URL, Session: jwt, AutoJoin: true})

	listing, err := c.ListPrograms(context.Background())
	if err != nil || !listing.Complete || len(listing.Programs) != 2 {
		t.Fatalf("ListPrograms = (len=%d, complete=%v, err=%v)", len(listing.Programs), listing.Complete, err)
	}

	callsBeforeClosed := totalCalls.Load()
	_, _, err = c.FetchScopeDetail(context.Background(), platform.Program{Handle: "5001", State: platform.StateClosed})
	if !errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("closed unjoined FetchScopeDetail err = %v, want ErrScopeUnavailable", err)
	}
	if totalCalls.Load() != callsBeforeClosed || detail5001.Load() != 0 {
		t.Fatalf("closed unjoined FetchScopeDetail must make 0 HTTP calls, made %d", totalCalls.Load()-callsBeforeClosed)
	}

	// Program 5003 looks open in listing but detail says status=3/archived: must NOT attempt join/info or POST join.
	_, _, err = c.FetchScopeDetail(context.Background(), platform.Program{Handle: "5003", State: platform.StateOpen})
	if !errors.Is(err, platform.ErrScopeUnavailable) {
		t.Fatalf("detail-closed FetchScopeDetail err = %v, want ErrScopeUnavailable", err)
	}
	if closedCalls.Load() != 1 || joinCalls.Load() != 0 {
		t.Fatalf("closedCalls=%d joinCalls=%d, want 1 and 0", closedCalls.Load(), joinCalls.Load())
	}

	// Open program 5002 FetchScopeDetail warms the detail cache; FetchProgramStats should skip 5001 and reuse 5002 from cache.
	entries, _, err := c.FetchScopeDetail(context.Background(), platform.Program{Handle: "5002", State: platform.StateOpen})
	if err != nil || len(entries) == 0 {
		t.Fatalf("FetchScopeDetail(5002) = (entries=%d, err=%v)", len(entries), err)
	}
	if got := detail5002.Load(); got != 1 {
		t.Fatalf("detail5002 after FetchScopeDetail = %d, want 1", got)
	}

	saved := map[string]platform.ProgramStats{}
	if err := c.FetchProgramStats(context.Background(), []string{"5001", "5002"}, func(_ []string, s map[string]platform.ProgramStats) error {
		for k, v := range s {
			saved[k] = v
		}
		return nil
	}); err != nil {
		t.Fatalf("FetchProgramStats: %v", err)
	}
	if detail5001.Load() != 0 {
		t.Fatalf("FetchProgramStats queried closed unjoined 5001 (%d times)", detail5001.Load())
	}
	if detail5002.Load() != 1 {
		t.Fatalf("FetchProgramStats did not reuse cached detail for 5002: detail hits = %d, want 1", detail5002.Load())
	}
	if _, ok := saved["5001"]; ok {
		t.Fatal("did not expect stats saved for closed unjoined 5001")
	}
	st, ok := saved["5002"]
	if !ok || !strings.Contains(st.Profile.Introduction, "Open Corp") || len(st.Rewards) != 1 {
		t.Fatalf("saved[5002] = %+v", st)
	}
}
