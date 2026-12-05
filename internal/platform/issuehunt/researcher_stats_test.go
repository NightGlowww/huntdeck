package issuehunt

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

	t.Run("reads authenticated profile from /users/authenticated", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/users/authenticated" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"id":"u1","uniqueName":"sample_user","displayName":"Sample Researcher","country":"JP"}}`))
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, APIKey: "ih_test"})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "sample_user" || rs.DisplayName != "Sample Researcher" || rs.Country != "JP" || rs.ProfileURL != "https://issuehunt.io/sample_user" {
			t.Errorf("got = %+v", rs)
		}
	})

	t.Run("UUID uniqueName hides raw UUID username while keeping DisplayName and ProfileURL", func(t *testing.T) {
		const uid = "a1b2c3d4-e5f6-4789-abcd-0123456789ef"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/users/authenticated" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"id":"` + uid + `","uniqueName":"` + uid + `","displayName":"Sample Researcher","country":"JP"}}`))
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, APIKey: "ih_test"})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "" {
			t.Errorf("Username = %q, want empty when uniqueName is UUID", rs.Username)
		}
		if rs.DisplayName != "Sample Researcher" {
			t.Errorf("DisplayName = %q, want Sample Researcher", rs.DisplayName)
		}
		if rs.ProfileURL != "https://issuehunt.io/"+uid {
			t.Errorf("ProfileURL = %q, want https://issuehunt.io/%s", rs.ProfileURL, uid)
		}
	})

	t.Run("enriches points and submittedCount from /users/{uniqueName}", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/users/authenticated":
				_, _ = w.Write([]byte(`{"data":{"id":"u1","uniqueName":"sample_user","displayName":"Sample Researcher","country":"JP"}}`))
			case "/users/sample_user":
				_, _ = w.Write([]byte(`{"data":{"id":"u1","uniqueName":"sample_user","points":42,"submittedCount":7}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, APIKey: "ih_test"})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Points == nil || *rs.Points != 42 {
			t.Errorf("Points = %v, want 42", rs.Points)
		}
		if rs.ReportsCount == nil || *rs.ReportsCount != 7 {
			t.Errorf("ReportsCount = %v, want 7", rs.ReportsCount)
		}
	})
}
