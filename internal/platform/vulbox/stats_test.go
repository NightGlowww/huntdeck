package vulbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestFetchProgramStats(t *testing.T) {
	jwt := makeTestJWT(t, time.Now().Add(2*time.Hour).Unix())
	var joinCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/web/account/basic-info":
			_, _ = w.Write(readFixture(t, "basic_info_ok.json"))
		case r.URL.Path == "/hacker/project/detail" && r.URL.Query().Get("id") == "9001":
			_, _ = w.Write([]byte(`{
				"code": 200,
				"msg": "ok",
				"data": {
					"id": 9001,
					"task_title": "Acme Enterprise SRC",
					"task_firm": "<p>Acme Corp is a sample vendor.</p>",
					"task_range": "<p>*.example.com</p>",
					"task_requirement": "<p>No automated scanning.</p>",
					"attack_rules": "<p>Do not target prod DB.</p>",
					"task_stime": "2026-10-01 09:00:00",
					"task_validation": "3",
					"status": 2,
					"hall_status": 2,
					"is_joined": 0,
					"need_sign_agreement": true,
					"audit_application": false,
					"reward_num": [{
						"date": "2026-10",
						"data": [{
							"grade_name": "Core Web",
							"low_min": 100, "low_max": 300,
							"middle_min": 500, "middle_max": 1000,
							"high_min": 1500, "high_max": 3000,
							"serious_min": 5000, "serious_max": 10000
						}]
					}]
				}
			}`))
		case r.URL.Path == "/hacker/project/detail" && r.URL.Query().Get("id") == "9404":
			_, _ = w.Write([]byte(`{"code":404,"msg":"not found","data":null}`))
		case strings.HasPrefix(r.URL.Path, "/hacker/project/join") || strings.Contains(r.URL.Path, "sign-agreement"):
			joinCalled.Store(true)
			http.Error(w, "stats must be read-only", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, Options{BaseURL: srv.URL, Session: jwt, AutoJoin: true})
	saved := map[string]platform.ProgramStats{}
	var batches [][]string
	err := c.FetchProgramStats(context.Background(), []string{"9001", "9404", "bad-id"}, func(b []string, s map[string]platform.ProgramStats) error {
		batches = append(batches, b)
		for k, v := range s {
			saved[k] = v
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if joinCalled.Load() {
		t.Fatal("FetchProgramStats triggered auto-join or agreement signing")
	}
	if len(batches) != 1 || len(saved) != 1 {
		t.Fatalf("batches=%v saved=%d, want 1 batch and 1 stat record", batches, len(saved))
	}
	st, ok := saved["9001"]
	if !ok {
		t.Fatal("missing stats for 9001")
	}
	if st.Currency != "CNY" || len(st.Rewards) != 1 || st.Rewards[0].Scope != "Core Web" || st.Rewards[0].Critical.Max != 10000 {
		t.Fatalf("rewards = (%s, %+v)", st.Currency, st.Rewards)
	}
	if st.Facts == nil || st.Facts.StartedAt == nil || st.Facts.OffersBounty == nil || !*st.Facts.OffersBounty {
		t.Fatalf("facts = %+v", st.Facts)
	}
	if st.Requirements == nil || !st.Requirements.IDVerified || !st.Requirements.Terms || st.Requirements.Application {
		t.Fatalf("requirements = %+v", st.Requirements)
	}
	if !strings.Contains(st.Profile.Introduction, "Acme Corp") || !strings.Contains(st.Profile.InScope, "*.example.com") ||
		!strings.Contains(st.Profile.OutScope, "prod DB") || !strings.Contains(st.Profile.FAQ, "automated scanning") {
		t.Fatalf("profile = %+v", st.Profile)
	}
}

func TestFetchProgramStatsSessionExpiredAndPublicMode(t *testing.T) {
	pub := newTestClient(t, Options{PublicOnly: true})
	called := false
	if err := pub.FetchProgramStats(context.Background(), []string{"9001"}, func([]string, map[string]platform.ProgramStats) error {
		called = true
		return nil
	}); err != nil || called {
		t.Fatalf("public mode FetchProgramStats = (err=%v, called=%v), want nil and false", err, called)
	}

	jwt := makeTestJWT(t, time.Now().Add(2*time.Hour).Unix())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/web/account/basic-info" {
			_, _ = w.Write(readFixture(t, "basic_info_ok.json"))
			return
		}
		_, _ = w.Write([]byte(`{"code":401004,"msg":"session expired"}`))
	}))
	t.Cleanup(srv.Close)

	c := newTestClient(t, Options{BaseURL: srv.URL, Session: jwt})
	err := c.FetchProgramStats(context.Background(), []string{"9001"}, func([]string, map[string]platform.ProgramStats) error { return nil })
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("FetchProgramStats 401004 err = %v, want ErrSessionExpired", err)
	}
}
