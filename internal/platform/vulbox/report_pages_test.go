package vulbox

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
		case "/web/account/basic-info":
			_, _ = w.Write(readFixture(t, "basic_info_ok.json"))
		case "/hacker/vulnerability/list":
			_, _ = w.Write([]byte(`{"code":200,"data":{"current_page":1,"last_page":2,"total":1,"data":[]},"msg":"success"}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Options{BaseURL: srv.URL, Session: "sample-token"})
	complete, err := c.FetchReports(t.Context(), nil, 0, func(context.Context, []platform.Report) error { return nil })
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}
