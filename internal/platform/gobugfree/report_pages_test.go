package gobugfree

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestIncompleteReportPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/payouts":
			_, _ = w.Write([]byte("[]"))
		case "/reports":
			items := make([]map[string]string, reportPageSize)
			for i := range items {
				items[i] = map[string]string{"id": strconv.Itoa(i + 1), "createdAt": "2026-01-02T10:00:00Z"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := newTestClient(t, Options{BaseURL: srv.URL, Token: "sample-access"})
	complete, err := c.FetchReports(t.Context(), nil, 0, func(context.Context, []platform.Report) error { return nil })
	if complete || err == nil {
		t.Errorf("malformed or truncated report listing returned complete=%v err=%v", complete, err)
	}
}
