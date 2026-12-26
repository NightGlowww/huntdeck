package issuehunt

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
		case "/users/authenticated":
			_, _ = w.Write(readFixture(t, "user_authenticated.json"))
		case "/users/00000000-0000-0000-0000-000000000001/activities":
			_, _ = w.Write(readFixture(t, "user_activities.json"))
		case "/reports":
			_, _ = w.Write([]byte(`{"page":1,"perPage":200,"total":1,"data":[]}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Options{BaseURL: srv.URL, APIKey: "ihk_sample_key"})
	complete, err := c.FetchReports(t.Context(), nil, 0, func(context.Context, []platform.Report) error { return nil })
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}
