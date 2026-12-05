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
				if rs.Verified == nil || *rs.Verified != tc.wantVer {
					t.Errorf("Verified = %v, want %v", rs.Verified, tc.wantVer)
				}
				if rs.Country != "CH" {
					t.Errorf("Country = %q, want CH", rs.Country)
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
