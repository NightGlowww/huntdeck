package yeswehack

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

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

	t.Run("falls back to /hunters/{username} when /user omits standing metrics", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/user":
				_, _ = w.Write([]byte(`{"username":"sample_hunter","kyc_status":"verified","country":"FR"}`))
			case "/hunters/sample_hunter":
				_, _ = w.Write([]byte(`{"username":"sample_hunter","points":450,"rank":88,"impact":12.5,"nb_reports":19}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Options{
			HTTP:    httpclient.New(httpclient.Options{Timeout: 5 * time.Second}),
			BaseURL: srv.URL,
			Now:     func() time.Time { return t0 },
			Token:   jwt(t0.Add(time.Hour)),
		})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "sample_hunter" || rs.ProfileURL != "https://yeswehack.com/hunters/sample_hunter" {
			t.Errorf("identity = %+v", rs)
		}
		if rs.Points == nil || *rs.Points != 450 || rs.Rank == nil || *rs.Rank != 88 {
			t.Errorf("points/rank = %v/%v, want 450/88", rs.Points, rs.Rank)
		}
		if rs.Impact == nil || *rs.Impact != 12.5 || rs.ReportsCount == nil || *rs.ReportsCount != 19 {
			t.Errorf("impact/reports = %v/%v", rs.Impact, rs.ReportsCount)
		}
		if rs.Verified == nil || !*rs.Verified {
			t.Errorf("verified = %v, want true", rs.Verified)
		}
	})

	t.Run("parses KYC status codes V, U, and nested kyc.status", func(t *testing.T) {
		cases := []struct {
			name     string
			payload  string
			wantBool bool
		}{
			{
				name:     "kyc_status V overrides verified=false",
				payload:  `{"username":"sample_hunter","kyc_status":"V","verified":false}`,
				wantBool: true,
			},
			{
				name:     "kyc_status V without verified field",
				payload:  `{"username":"sample_hunter","kyc_status":"V"}`,
				wantBool: true,
			},
			{
				name:     "kyc_status U yields unverified",
				payload:  `{"username":"sample_hunter","kyc_status":"U"}`,
				wantBool: false,
			},
			{
				name:     "nested kyc.status V yields verified",
				payload:  `{"username":"sample_hunter","kyc":{"status":"V"}}`,
				wantBool: true,
			},
			{
				name:     "kyc boolean true overrides verified=false",
				payload:  `{"username":"sample_hunter","kyc":true,"verified":false}`,
				wantBool: true,
			},
			{
				name:     "kyc boolean false yields unverified",
				payload:  `{"username":"sample_hunter","kyc":false}`,
				wantBool: false,
			},
			{
				name:     "kyc string V yields verified",
				payload:  `{"username":"sample_hunter","kyc":"V"}`,
				wantBool: true,
			},
			{
				name:     "kyc_level REGULAR yields verified",
				payload:  `{"username":"sample_hunter","kyc_level":"REGULAR"}`,
				wantBool: true,
			},
			{
				name:     "identity_verified true yields verified",
				payload:  `{"username":"sample_hunter","identity_verified":true,"verified":false}`,
				wantBool: true,
			},
			{
				name:     "wallet.kyc.status VALIDATED yields verified",
				payload:  `{"username":"sample_hunter","wallet":{"kyc":{"status":"VALIDATED"}}}`,
				wantBool: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/user":
						_, _ = w.Write([]byte(tc.payload))
					case "/hunters/sample_hunter":
						_, _ = w.Write([]byte(`{"username":"sample_hunter","points":10,"rank":50}`))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Options{
					HTTP:    httpclient.New(httpclient.Options{Timeout: 5 * time.Second}),
					BaseURL: srv.URL,
					Now:     func() time.Time { return t0 },
					Token:   jwt(t0.Add(time.Hour)),
				})
				if err != nil {
					t.Fatal(err)
				}
				rs, err := c.FetchResearcherStats(context.Background())
				if err != nil {
					t.Fatalf("FetchResearcherStats: %v", err)
				}
				if rs.Verified == nil || *rs.Verified != tc.wantBool {
					t.Errorf("Verified = %v, want %v", rs.Verified, tc.wantBool)
				}
			})
		}
	})
}
