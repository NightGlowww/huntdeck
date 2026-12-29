package mcpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRetestWriteToolIsScoped(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var in map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || string(in["last_retested_at"]) != "null" || string(in["retest_revision"]) != "0" || in["id"] != nil {
			t.Error("bad revision, timestamp or ID in body")
		}
		if r.Method != "POST" || r.URL.RequestURI() != "/api/v1/reports/7/retest" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected review route")
		}
		_, _ = w.Write([]byte(`{"retest_revision":1}`))
	}))
	defer srv.Close()
	args := map[string]any{"id": 7, "retest_revision": 0, "retest_status": "completed", "retest_outcome": "not_reproduced", "last_retested_at": nil}
	rw := New(srv.URL, "", "test", false)
	ro := New(srv.URL, "", "test", true)
	if _, err := ro.callTool(t.Context(), "huntdeck_report_retest", args); err == nil || calls.Load() != 0 {
		t.Error("read-only write permitted")
	}
	for _, tool := range ro.toolList() {
		if tool["name"] == "huntdeck_report_retest" {
			t.Fatal("read-only announced a write")
		}
	}
	for _, bad := range []map[string]any{
		{"id": 1, "retest_status": "pending"},
		{"id": 1.5, "retest_revision": 0, "retest_status": "pending"},
		{"id": 1, "retest_revision": -1, "retest_status": "completed"},
		{"id": 1, "retest_revision": 0, "retest_status": "blocked"},
		{"id": 1, "retest_revision": 0, "retest_status": "completed", "retest_outcome": "other"},
		{"id": 1, "retest_revision": 0, "retest_status": "pending", "external_command": true},
	} {
		if _, err := rw.callTool(t.Context(), "huntdeck_report_retest", bad); err == nil || calls.Load() != 0 {
			t.Fatal("unsafe or incomplete request reached server")
		}
	}
	if _, err := rw.callTool(t.Context(), "huntdeck_report_retest", args); err != nil || calls.Load() != 1 {
		t.Fatalf("review write failed: %v", err)
	}
}
