package intigriti

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestFetchResearcherStats(t *testing.T) {
	t.Run("token-only client returns ErrNoWebLogin", func(t *testing.T) {
		c, err := New(Options{Token: "pat"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.FetchResearcherStats(context.Background())
		if !errors.Is(err, platform.ErrNoWebLogin) {
			t.Fatalf("err = %v, want ErrNoWebLogin", err)
		}
	})

	t.Run("reads reputation, rank and KYC flags from MyAccount", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/user/user" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"userName":"sample_hunter","userId":"u1","reputation":340,"rank":112,"identityChecked":2,"sanctionCleared":true,"profileCompleted":true,"country":"BE"}`))
		}))
		defer srv.Close()

		appURL, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		jar.SetCookies(appURL, []*http.Cookie{{Name: appSessionCookie, Value: "session"}})

		c, err := New(Options{
			Token:    "pat",
			HTTP:     httpclient.New(httpclient.Options{Jar: jar, Timeout: 5 * time.Second}),
			BaseURL:  srv.URL + "/external/researcher",
			AppURL:   srv.URL,
			Email:    "hunter@example.com",
			Password: "secret",
			Jar:      jar,
			Login:    func(context.Context) error { return nil },
		})
		if err != nil {
			t.Fatal(err)
		}

		rs, err := c.FetchResearcherStats(context.Background())
		if err != nil {
			t.Fatalf("FetchResearcherStats: %v", err)
		}
		if rs.Username != "sample_hunter" || !strings.HasSuffix(rs.ProfileURL, "/profile/sample_hunter") {
			t.Errorf("identity = %+v", rs)
		}
		if rs.AllTime.Reputation == nil || *rs.AllTime.Reputation != 340 {
			t.Errorf("reputation = %v, want 340", rs.AllTime.Reputation)
		}
		if rs.Rank == nil || *rs.Rank != 112 {
			t.Errorf("rank = %v, want 112", rs.Rank)
		}
		if rs.Verified == nil || !*rs.Verified || rs.SanctionCleared == nil || !*rs.SanctionCleared {
			t.Errorf("verification flags = %v / %v", rs.Verified, rs.SanctionCleared)
		}
	})
}
