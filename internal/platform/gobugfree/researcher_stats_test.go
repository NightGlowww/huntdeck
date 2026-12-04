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
}
