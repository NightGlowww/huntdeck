package gobugfree

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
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

	t.Run("reads handle and visibility from /settings", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/settings" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"userId":10001,"handle":"sample_hunter","displayName":"Sample User","country":"CH","isPublic":true}`))
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, Token: "Bearer header.payload.sig"})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "sample_hunter" || rs.DisplayName != "Sample User" || rs.Country != "CH" || !strings.HasSuffix(rs.ProfileURL, "/hackers/sample_hunter") {
			t.Errorf("got = %+v", rs)
		}
	})

	t.Run("reads reputation and verificationLevel from /researchers/{handle}", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			level   string
			wantVer bool
		}{
			{"identity", "identity", true},
			{"background_check", "background_check", true},
			{"none", "none", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/settings":
						_, _ = w.Write([]byte(`{"userId":10001,"handle":"sample_hunter","displayName":"Sample User","isPublic":true}`))
					case "/researchers/sample_hunter":
						_, _ = w.Write([]byte(`{"handle":"sample_hunter","reputation":42,"tier":"Active","verificationLevel":"` + tc.level + `","country":"CH"}`))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Options{BaseURL: srv.URL, Token: "Bearer header.payload.sig"})
				if err != nil {
					t.Fatal(err)
				}
				rs, err := c.FetchResearcherStats(context.Background())
				if err != nil {
					t.Fatalf("FetchResearcherStats: %v", err)
				}
				if rs.AllTime.Reputation == nil || *rs.AllTime.Reputation != 42 {
					t.Errorf("AllTime.Reputation = %v, want 42", rs.AllTime.Reputation)
				}
				if rs.SeasonTier != "Active" {
					t.Errorf("SeasonTier = %q, want Active", rs.SeasonTier)
				}
				if rs.Verified == nil || *rs.Verified != tc.wantVer {
					t.Errorf("Verified = %v, want %v", rs.Verified, tc.wantVer)
				}
				if rs.Country != "CH" {
					t.Errorf("Country = %q, want CH", rs.Country)
				}
			})
		}
	})

	t.Run("reads pending-report budget via SetCapHandles and handles unlimited", func(t *testing.T) {
		intPtr := func(v int) *int { return &v }
		for _, tc := range []struct {
			name        string
			payload     string
			wantOpenLim *int
			wantRem     *int
			wantAtCap   bool
			wantTier    string
		}{
			{
				name:        "pendingReportBudget explicit remaining",
				payload:     `{"pendingReportBudget":{"limit":10,"used":2,"remaining":8,"tier":"New"}}`,
				wantOpenLim: intPtr(10),
				wantRem:     intPtr(8),
				wantTier:    "New",
			},
			{
				name:        "budget computes remaining from max minus used",
				payload:     `{"budget":{"max":10,"used":0}}`,
				wantOpenLim: intPtr(10),
				wantRem:     intPtr(10),
			},
			{
				name:        "unlimited budget leaves OpenLimit nil",
				payload:     `{"pendingReportBudget":{"unlimited":true}}`,
				wantOpenLim: nil,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch r.URL.Path {
					case "/settings":
						_, _ = w.Write([]byte(`{"userId":10001,"handle":"sample_hunter","displayName":"Sample User","isPublic":true}`))
					case "/researchers/sample_hunter":
						_, _ = w.Write([]byte(`{"handle":"sample_hunter","reputation":0,"tier":"New","verificationLevel":"identity"}`))
					case "/engagements/acme/acme-bounty/submit":
						_, _ = w.Write([]byte(tc.payload))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Options{BaseURL: srv.URL, Token: "Bearer header.payload.sig"})
				if err != nil {
					t.Fatal(err)
				}
				c.SetCapHandles([]string{"acme--acme-bounty"})
				rs, err := c.FetchResearcherStats(context.Background())
				if err != nil {
					t.Fatalf("FetchResearcherStats: %v", err)
				}
				if tc.wantOpenLim == nil {
					if rs.OpenLimit != nil {
						t.Errorf("OpenLimit = %v, want nil", *rs.OpenLimit)
					}
				} else {
					if rs.OpenLimit == nil || *rs.OpenLimit != *tc.wantOpenLim {
						t.Errorf("OpenLimit = %v, want %d", rs.OpenLimit, *tc.wantOpenLim)
					}
					if rs.RemainingReports == nil || *rs.RemainingReports != *tc.wantRem {
						t.Errorf("RemainingReports = %v, want %d", rs.RemainingReports, *tc.wantRem)
					}
					if rs.AtCap == nil || *rs.AtCap != tc.wantAtCap {
						t.Errorf("AtCap = %v, want %v", rs.AtCap, tc.wantAtCap)
					}
				}
				if tc.wantTier != "" && rs.SeasonTier != tc.wantTier {
					t.Errorf("SeasonTier = %q, want %q", rs.SeasonTier, tc.wantTier)
				}
			})
		}
	})

	t.Run("parses /reports HTML pending-report budget and normalizes lowercase tier", func(t *testing.T) {
		intPtr := func(v int) *int { return &v }
		for _, tc := range []struct {
			name        string
			html        string
			wantOpenLim *int
			wantRem     *int
			wantAtCap   bool
		}{
			{
				name:        "0 of 10 slots used",
				html:        `<html><body><div><p>Pending-report budget</p><strong>0 of 10 slots used</strong><span>10 remaining</span></div></body></html>`,
				wantOpenLim: intPtr(10),
				wantRem:     intPtr(10),
				wantAtCap:   false,
			},
			{
				name:        "3 of 10 slots used",
				html:        `<html><body><div>Pending-report budget <b>3 of 10 slots used</b></div></body></html>`,
				wantOpenLim: intPtr(10),
				wantRem:     intPtr(7),
				wantAtCap:   false,
			},
			{
				name:        "10 of 10 slots used at cap",
				html:        `<html><body><div>Pending-report budget <b>10 of 10 slots used</b> 0 remaining</div></body></html>`,
				wantOpenLim: intPtr(10),
				wantRem:     intPtr(0),
				wantAtCap:   true,
			},
			{
				name:        "unlimited pending-report budget",
				html:        `<html><body><div>Pending-report budget <b>unlimited</b></div></body></html>`,
				wantOpenLim: nil,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/settings":
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"userId":10001,"handle":"sample_hunter","displayName":"Sample User","isPublic":true}`))
					case "/researchers/sample_hunter":
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(`{"handle":"sample_hunter","reputation":0,"tier":"new","verificationLevel":"identity"}`))
					case "/reports":
						w.Header().Set("Content-Type", "text/html; charset=utf-8")
						_, _ = w.Write([]byte(tc.html))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Options{BaseURL: srv.URL, Token: "Bearer header.payload.sig"})
				if err != nil {
					t.Fatal(err)
				}
				rs, err := c.FetchResearcherStats(context.Background())
				if err != nil {
					t.Fatalf("FetchResearcherStats: %v", err)
				}
				if rs.SeasonTier != "New" {
					t.Errorf("SeasonTier = %q, want New", rs.SeasonTier)
				}
				if tc.wantOpenLim == nil {
					if rs.OpenLimit != nil {
						t.Errorf("OpenLimit = %v, want nil", *rs.OpenLimit)
					}
					return
				}
				if rs.OpenLimit == nil || *rs.OpenLimit != *tc.wantOpenLim {
					t.Errorf("OpenLimit = %v, want %d", rs.OpenLimit, *tc.wantOpenLim)
				}
				if rs.RemainingReports == nil || *rs.RemainingReports != *tc.wantRem {
					t.Errorf("RemainingReports = %v, want %d", rs.RemainingReports, *tc.wantRem)
				}
				if rs.AtCap == nil || *rs.AtCap != tc.wantAtCap {
					t.Errorf("AtCap = %v, want %v", rs.AtCap, tc.wantAtCap)
				}
			})
		}
	})

	t.Run("falls back to /verification when /researchers/{handle} returns 404", func(t *testing.T) {
		for _, payload := range []string{
			`{"verificationLevel":"identity"}`,
			`{"verified":true}`,
			`{"latestAttempt":{"status":"approved"}}`,
		} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/settings":
					_, _ = w.Write([]byte(`{"userId":10001,"handle":"sample_hunter","displayName":"Sample User","isPublic":false}`))
				case "/verification":
					_, _ = w.Write([]byte(payload))
				default:
					http.NotFound(w, r)
				}
			}))
			c, err := New(Options{BaseURL: srv.URL, Token: "Bearer header.payload.sig"})
			if err != nil {
				srv.Close()
				t.Fatal(err)
			}
			rs, err := c.FetchResearcherStats(context.Background())
			srv.Close()
			if err != nil {
				t.Fatalf("FetchResearcherStats(%s): %v", payload, err)
			}
			if rs.Verified == nil || !*rs.Verified {
				t.Errorf("payload %s -> Verified = %v, want true", payload, rs.Verified)
			}
		}
	})
}
