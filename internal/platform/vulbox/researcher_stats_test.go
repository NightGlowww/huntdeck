package vulbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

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

	t.Run("merges user-info statistics and basic-info level/season", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/web/account/basic-info":
				_, _ = w.Write([]byte(`{"code":200,"data":{"logged":true,"user":{"uid":10001,"username":"sample_hunter","season":{"top":"999+","score":120,"dan":"白银"}},"level":{"enable":true,"level_id":2,"name":"初级白帽","exp_cur":33,"exp_max":360,"exp_total":114}},"msg":"success"}`))
			case "/web/home/user-info":
				_, _ = w.Write([]byte(`{"code":200,"data":{"logged":true,"user":{"uid":10001,"username":"sample_hunter"},"statistics":{"ranking":"9999+","season_score":120,"bug_count":5,"bug_confirm_rate":"20%","month_bounty":"-"}},"msg":"success"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, WebURL: srv.URL, Session: "eyJhbGciOiJub25lIn0.e30."})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "sample_hunter" || rs.RankLabel != "9999+" || rs.Rank != nil {
			t.Errorf("identity/rank = %+v", rs)
		}
		if rs.AcceptanceRate == nil || *rs.AcceptanceRate != 20 {
			t.Errorf("acceptance = %v, want 20", rs.AcceptanceRate)
		}
		if rs.ReportsCount == nil || *rs.ReportsCount != 5 || rs.SeasonScore == nil || *rs.SeasonScore != 120 {
			t.Errorf("reports/season = %v/%v, want 5/120", rs.ReportsCount, rs.SeasonScore)
		}
		if rs.SeasonTier != "白银" || rs.LevelName != "初级白帽" || rs.LevelCur == nil || *rs.LevelCur != 33 || rs.LevelMax == nil || *rs.LevelMax != 360 {
			t.Errorf("tier/level = %+v", rs)
		}
		if rs.MonthBounty != "" {
			t.Errorf("month bounty = %q, want empty for '-'", rs.MonthBounty)
		}
	})

	t.Run("reads real-name KYC status from compare_for_real_status and real_name", func(t *testing.T) {
		cases := []struct {
			name     string
			userJSON string
			want     *bool
		}{
			{
				name:     "status 2 verified",
				userJSON: `{"uid":10001,"username":"sample_hunter","compare_for_real_status":2,"real_name":"**三"}`,
				want:     func() *bool { v := true; return &v }(),
			},
			{
				name:     "status 0 empty real_name unverified",
				userJSON: `{"uid":10001,"username":"sample_hunter","compare_for_real_status":0,"real_name":""}`,
				want:     func() *bool { v := false; return &v }(),
			},
			{
				name:     "omitted leaves nil",
				userJSON: `{"uid":10001,"username":"sample_hunter"}`,
				want:     nil,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/web/account/basic-info":
						_, _ = w.Write([]byte(`{"code":200,"data":{"logged":true,"user":` + tc.userJSON + `},"msg":"success"}`))
					case "/web/home/user-info":
						_, _ = w.Write([]byte(`{"code":200,"data":{"logged":true,"user":{"uid":10001,"username":"sample_hunter"},"statistics":{}},"msg":"success"}`))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Options{BaseURL: srv.URL, WebURL: srv.URL, Session: "eyJhbGciOiJub25lIn0.e30."})
				if err != nil {
					t.Fatal(err)
				}
				rs, err := c.FetchResearcherStats(context.Background())
				if err != nil {
					t.Fatalf("FetchResearcherStats: %v", err)
				}
				if tc.want == nil {
					if rs.Verified != nil {
						t.Errorf("Verified = %v, want nil", *rs.Verified)
					}
				} else if rs.Verified == nil || *rs.Verified != *tc.want {
					t.Errorf("Verified = %v, want %v", rs.Verified, *tc.want)
				}
			})
		}
	})
}
