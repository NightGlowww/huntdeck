package inspectiv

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

	t.Run("reads username and program counts from /accounts/profile/", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/accounts/user":
				_, _ = w.Write([]byte(`{"token":"tok","user_type":"researcher","active":true,"email_confirmed":true}`))
			case "/accounts/profile/":
				_, _ = w.Write([]byte(`{"uuid":"u1","user_name":"sample_user","user_type":"researcher","followed_programs":["p1","p2"],"assigned_programs":["a1"]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Options{BaseURL: srv.URL, WebURL: srv.URL, Token: "0123456789abcdef0123456789abcdef01234567"})
		if err != nil {
			t.Fatal(err)
		}
		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "sample_user" {
			t.Errorf("username = %q, want sample_user", rs.Username)
		}
		if rs.FollowedPrograms == nil || *rs.FollowedPrograms != 2 || rs.AssignedPrograms == nil || *rs.AssignedPrograms != 1 {
			t.Errorf("followed/assigned = %v/%v, want 2/1", rs.FollowedPrograms, rs.AssignedPrograms)
		}
	})
}
