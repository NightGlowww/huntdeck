package cyberbay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestIncompleteReportPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/userservice/account/info":
			_, _ = w.Write(mustReadFixture(t, "account_info.json"))
		case "/rewardservice/payment/transactions":
			_, _ = w.Write(mustReadFixture(t, "transactions.json"))
		case "/bountyservice/reports":
			_, _ = w.Write([]byte(`{"hits":[],"total":1}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, err := New(Options{BaseURL: srv.URL, WebURL: srv.URL, Token: "tok-rep", Rate: 1000})
	if err != nil {
		t.Fatal(err)
	}
	complete, err := c.FetchReports(t.Context(), nil, 0, func(context.Context, []platform.Report) error { return nil })
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}
