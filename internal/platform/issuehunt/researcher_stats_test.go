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
}
