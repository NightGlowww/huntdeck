package intigriti

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mdpsec/huntdeck/internal/httpclient"
)

func TestPayoutsFollowShortPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("offset") {
		case "0":
			_, _ = w.Write([]byte(`{"maxCount":2,"records":[{"id":"one","paidAt":1790000000}]}`))
		case "1":
			_, _ = w.Write([]byte(`{"maxCount":2,"records":[{"id":"two","paidAt":1790000001}]}`))
		default:
			t.Error("payout offset skipped records")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c, err := New(Options{Token: "fixture", BaseURL: srv.URL, HTTP: httpclient.New(httpclient.Options{RatePerSecond: 1000, MaxAttempts: 1})})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.payoutDates(t.Context())
	if err != nil || len(got) != 2 {
		t.Errorf("got %d dates, want both pages (%v)", len(got), err)
	}
}
