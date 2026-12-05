package bugcrowd

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestFetchResearcherStats(t *testing.T) {
	t.Run("public client returns ErrNoWebLogin", func(t *testing.T) {
		c, err := New(Options{})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.FetchResearcherStats(context.Background())
		if !errors.Is(err, platform.ErrNoWebLogin) {
			t.Fatalf("err = %v, want ErrNoWebLogin", err)
		}
	})

	t.Run("reads submission caps and accuracy rate", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/engagements/acme-bb/submissions/new" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<div data-react-props="{&quot;submissionThrottleCaps&quot;:{&quot;reason&quot;:&quot;weekly_limit&quot;,&quot;weeklyCap&quot;:6,&quot;weeklyRemaining&quot;:4,&quot;weeklyNextSlotAt&quot;:&quot;2026-10-16T12:00:00Z&quot;,&quot;openLimit&quot;:5,&quot;earliestLiftAt&quot;:&quot;2026-10-17T08:00:00Z&quot;,&quot;atCap&quot;:false,&quot;acceptanceRate&quot;:83.5,&quot;threshold&quot;:50.0,&quot;evaluatedCount&quot;:12,&quot;minEvaluated&quot;:5,&quot;evaluationWindowDays&quot;:90}}"></div>`))
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, Email: "hunter@example.com", Password: "secret"})
		if err != nil {
			t.Fatal(err)
		}
		c.SetCapHandle("acme-bb")

		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.WeeklyCap == nil || *rs.WeeklyCap != 6 || rs.WeeklyRemaining == nil || *rs.WeeklyRemaining != 4 {
			t.Errorf("weekly cap/rem = %v/%v, want 6/4", rs.WeeklyCap, rs.WeeklyRemaining)
		}
		if rs.WeeklyNextSlotAt != "2026-10-16T12:00:00Z" {
			t.Errorf("weeklyNextSlotAt = %q, want 2026-10-16T12:00:00Z", rs.WeeklyNextSlotAt)
		}
		if rs.OpenLimit == nil || *rs.OpenLimit != 5 {
			t.Errorf("openLimit = %v, want 5", rs.OpenLimit)
		}
		if rs.CapLiftAt != "2026-10-17T08:00:00Z" {
			t.Errorf("capLiftAt = %q, want 2026-10-17T08:00:00Z", rs.CapLiftAt)
		}
		if rs.AcceptanceRate == nil || *rs.AcceptanceRate != 83.5 || rs.AcceptanceThreshold == nil || *rs.AcceptanceThreshold != 50.0 {
			t.Errorf("acceptance = %v/%v, want 83.5/50.0", rs.AcceptanceRate, rs.AcceptanceThreshold)
		}
		if rs.EvaluatedCount == nil || *rs.EvaluatedCount != 12 || rs.EvaluationWindow == nil || *rs.EvaluationWindow != 90 {
			t.Errorf("eval = %v in %v days", rs.EvaluatedCount, rs.EvaluationWindow)
		}
	})

	t.Run("falls back across handles on null caps and promotes working handle", func(t *testing.T) {
		var calls []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/engagements/") {
				calls = append(calls, r.URL.Path)
			}
			w.Header().Set("Content-Type", "text/html")
			switch r.URL.Path {
			case "/engagements/null-vdp/submissions/new":
				_, _ = w.Write([]byte(`<div data-react-props="{&quot;submissionThrottleCaps&quot;:null,&quot;other&quot;:{&quot;a&quot;:1}}"></div>`))
			case "/engagements/good-bb/submissions/new":
				_, _ = w.Write([]byte(`<div data-react-props="{&quot;submissionThrottleCaps&quot;:{&quot;reason&quot;:&quot;weekly_limit&quot;,&quot;weeklyCap&quot;:6,&quot;weeklyRemaining&quot;:4,&quot;atCap&quot;:false,&quot;acceptanceRate&quot;:80.0,&quot;threshold&quot;:50.0,&quot;evaluatedCount&quot;:10,&quot;minEvaluated&quot;:5,&quot;evaluationWindowDays&quot;:90}}"></div>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, Email: "hunter@example.com", Password: "secret"})
		if err != nil {
			t.Fatal(err)
		}
		c.SetCapHandles([]string{"null-vdp", "good-bb"})

		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("first FetchResearcherStats: %v", err)
		}
		if rs.WeeklyCap == nil || *rs.WeeklyCap != 6 || rs.WeeklyRemaining == nil || *rs.WeeklyRemaining != 4 {
			t.Fatalf("weekly cap/rem = %v/%v, want 6/4", rs.WeeklyCap, rs.WeeklyRemaining)
		}
		if len(calls) != 2 || calls[0] != "/engagements/null-vdp/submissions/new" || calls[1] != "/engagements/good-bb/submissions/new" {
			t.Fatalf("unexpected first call sequence: %v", calls)
		}

		// Second call hits the promoted working handle directly.
		calls = nil
		rs2, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("second FetchResearcherStats: %v", err)
		}
		if rs2.WeeklyCap == nil || *rs2.WeeklyCap != 6 {
			t.Fatalf("second weekly cap = %v, want 6", rs2.WeeklyCap)
		}
		if len(calls) != 1 || calls[0] != "/engagements/good-bb/submissions/new" {
			t.Fatalf("promoted handle not used first: %v", calls)
		}
	})

	t.Run("returns error when all candidate handles fail or return null", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if r.URL.Path == "/engagements/h1/submissions/new" {
				_, _ = w.Write([]byte(`<div data-react-props="{&quot;submissionThrottleCaps&quot;:null}"></div>`))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, Email: "hunter@example.com", Password: "secret"})
		if err != nil {
			t.Fatal(err)
		}
		c.SetCapHandles([]string{"h1", "h2"})

		if _, err := c.FetchResearcherStats(context.Background()); err == nil {
			t.Fatal("expected error when all handles fail or return null")
		}
	})

	t.Run("enriches points, rank, username, country, and identity verification from profile-service", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			idvJSON      string
			wantVerified bool
		}{
			{
				name:         "verified",
				idvJSON:      `{"data":[{"status":"SUCCEEDED","scanResponse":"APPROVED_VERIFIED"}]}`,
				wantVerified: true,
			},
			{
				name:         "unverified",
				idvJSON:      `{"data":[]}`,
				wantVerified: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/engagements/acme-bb/submissions/new":
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write([]byte(`<div data-react-props="{&quot;submissionThrottleCaps&quot;:{&quot;reason&quot;:&quot;weekly_limit&quot;,&quot;weeklyCap&quot;:6,&quot;weeklyRemaining&quot;:4,&quot;atCap&quot;:false,&quot;acceptanceRate&quot;:83.5,&quot;threshold&quot;:50.0,&quot;evaluatedCount&quot;:12,&quot;minEvaluated&quot;:5,&quot;evaluationWindowDays&quot;:90}}"></div>`))
					case "/profile-service/v1/profile":
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"username":"bc_hunter","countryCode":"CHN"}`))
					case "/profile-service/v1/profiles/bc_hunter/performanceStatistics":
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"rank":1234,"allTimePoints":240,"accuracy":83.5}`))
					case "/profile-service/v1/profile/identityVerification":
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(tc.idvJSON))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Options{
					BaseURL:  srv.URL,
					Email:    "hunter@example.com",
					Password: "secret",
					HTTP:     httpclient.Options{RatePerSecond: 100, Burst: 20},
				})
				if err != nil {
					t.Fatal(err)
				}
				c.SetCapHandle("acme-bb")

				rs, err := c.FetchResearcherStats(context.Background())
				if err != nil {
					t.Fatalf("FetchResearcherStats: %v", err)
				}
				if rs.Username != "bc_hunter" || rs.Country != "CHN" || rs.ProfileURL != srv.URL+"/h/bc_hunter" {
					t.Errorf("identity = %+v", rs)
				}
				if rs.Points == nil || *rs.Points != 240 || rs.Rank == nil || *rs.Rank != 1234 {
					t.Errorf("points/rank = %v/%v, want 240/1234", rs.Points, rs.Rank)
				}
				if rs.Verified == nil || *rs.Verified != tc.wantVerified {
					t.Errorf("verified = %v, want %v", rs.Verified, tc.wantVerified)
				}
			})
		}
	})
}
