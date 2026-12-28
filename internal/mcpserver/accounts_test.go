package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAccountAndReportQueriesStayScoped(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(r.Method + " " + r.URL.RequestURI()))
	}))
	defer upstream.Close()
	s := New(upstream.URL, "", "test", true)
	for _, tt := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"huntdeck_accounts", nil, "GET /api/v1/accounts"},
		{"huntdeck_accounts", map[string]any{"platform": "bugcrowd"}, "GET /api/v1/accounts?platform=bugcrowd"},
		{"huntdeck_reports_analytics", map[string]any{"platform": "inspectiv", "range": "3m"}, "GET /api/v1/reports/analytics?platform=inspectiv&range=3m"},
		{"huntdeck_report", map[string]any{"id": 42, "view": "evidence"}, "GET /api/v1/reports/42/evidence"},
		{"huntdeck_reports", map[string]any{"reopened": false, "needs_retest": true, "rejection_reason": "Not verifiable", "updated_since": "7d", "last_activity_since": "24h", "status": "reopened_then_rejected"}, "GET /api/v1/reports?last_activity_since=24h&limit=50&needs_retest=true&rejection_reason=Not+verifiable&reopened=false&status=reopened_then_rejected&updated_since=7d"},
		{"huntdeck_reports", map[string]any{"program": 23, "status": "duplicate"}, "GET /api/v1/reports?limit=50&program=23&status=duplicate"},
		{"huntdeck_onepassword_verify", map[string]any{"platform": "bugcrowd"}, "POST /api/v1/1password/verify?platform=bugcrowd"},
	} {
		out, err := s.callTool(t.Context(), tt.name, tt.args)
		if err != nil || !strings.Contains(out, tt.want) {
			t.Errorf("%s: got %q, %v", tt.name, out, err)
		}
	}
	for _, bad := range []map[string]any{{"platform": ""}, {"platform": false}, {"platform": "   "}, {"unknown_selector": "bugcrowd"}} {
		before := calls.Load()
		if _, err := s.callTool(t.Context(), "huntdeck_onepassword_verify", bad); err == nil || calls.Load() != before {
			t.Error("invalid scope could verify the entire vault")
		}
	}
}
