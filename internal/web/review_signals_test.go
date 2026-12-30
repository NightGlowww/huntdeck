package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestMCPReportRetestUnknownTime(t *testing.T) {
	e := newTestEnv(t)
	id := e.addReviewReport(t)
	client := e.client()
	payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"huntdeck_report_retest","arguments":{"id":%d,"retest_revision":0,"retest_status":"completed","last_retested_at":null,"hours_spent":0,"retest_outcome":"not_reproduced"}}}`, id)
	call := func() (bool, string) {
		t.Helper()
		status, body := mcpRequest(t, client, e.srv.URL+"/mcp/rpc", payload, "", nil)
		var rpc struct {
			Result struct {
				IsError bool
				Content []struct{ Text string }
			}
		}
		if status != http.StatusOK || json.Unmarshal([]byte(body), &rpc) != nil || len(rpc.Result.Content) != 1 {
			t.Fatalf("MCP review did not return a tool result, HTTP %d", status)
		}
		return rpc.Result.IsError, rpc.Result.Content[0].Text
	}
	failed, raw := call()
	var saved map[string]any
	if failed || json.Unmarshal([]byte(raw), &saved) != nil || saved["retest_revision"] != float64(1) || saved["hours_spent"] != float64(0) || saved["retest_recorded_at"] == nil {
		t.Fatalf("write failed or receipt was incomplete: %s", raw)
	}
	if at, present := saved["last_retested_at"]; !present || at != nil {
		t.Fatal("unknown test time was replaced by the write time")
	}
	if failed, msg := call(); !failed || !strings.Contains(msg, "409") {
		t.Fatalf("replay accepted or wrong failure: %s", msg)
	}
	res, b := e.do(client, "GET", fmt.Sprintf("/api/v1/reports/%d", id), nil, nil)
	var report apiMyReportDetailJSON
	if res.StatusCode != 200 || json.Unmarshal([]byte(b), &report) != nil || report.RetestOutcome != "not_reproduced" || report.RawState != "rejected" || report.NeedsRetest || report.LastRetestedAt != nil || len(report.Retests) != 1 || len(report.Events) != 3 {
		t.Error("wrong retest history, platform events or decision after replay")
	}
	for _, path := range []string{"/api/v1/reports?status=retested", "/reports?status=retested", "/reports.csv?status=retested"} {
		if res, b := e.do(client, "GET", path, nil, nil); res.StatusCode != 200 || !strings.Contains(b, "Sample decision") {
			t.Errorf("%s omitted an undated completed review", path)
		}
	}
	_, b = e.do(client, "GET", fmt.Sprintf("/api/v1/reports/%d/evidence", id), nil, nil)
	var evidence struct {
		Retests []map[string]any `json:"retest_history"`
	}
	if err := json.Unmarshal([]byte(b), &evidence); err != nil || len(evidence.Retests) != 1 {
		t.Fatal("missing evidence history")
	}
	if at, ok := evidence.Retests[0]["last_retested_at"]; !ok || at != nil || evidence.Retests[0]["recorded_at"] == nil {
		t.Error("evidence confuses unknown completion time with the write time")
	}
	_, b = e.do(client, "GET", "/api/v1/reports/analytics", nil, nil)
	var stats struct{ Reviews map[string]any }
	if err := json.Unmarshal([]byte(b), &stats); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{"retested": float64(1), "not_reproduced": float64(1), "overturned": float64(0), "upheld": float64(0), "uphold_rate": nil, "overturn_rate": nil, "needs_retest": float64(0)} {
		if got, ok := stats.Reviews[key]; !ok || got != want {
			t.Errorf("reviews.%s: %v, want %v", key, got, want)
		}
	}
}

func (e *testEnv) addClosureReport(t *testing.T) {
	t.Helper()
	at := e.store.Now().Add(-time.Hour)
	reply := at.Add(6 * time.Second)
	r := platform.Report{Key: "closed-sample", ProgramName: "Example Team", Title: "Routine notice", State: platform.ReportDuplicate, RawState: "unresolved (duplicate)", SubmittedAt: at.Add(-time.Hour), LastActivityAt: &reply, Detailed: true,
		Events: []platform.ReportEvent{
			{At: at, Kind: platform.EventState, To: "duplicate"},
			{At: reply, Kind: platform.EventCommentProgram, AuthorRole: platform.EventRoleTriage, Body: "message"},
		}}
	if _, err := e.store.SaveReports(t.Context(), "hackerone", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
}

func TestPostClosureActivityIsSeparate(t *testing.T) {
	e := newTestEnv(t)
	e.addReviewReport(t)
	e.addClosureReport(t)
	c := e.client()
	for _, q := range []string{"status=reopened", "reopened=true", "status=needs_retest", "needs_retest=true", "status=reopened_then_rejected"} {
		res, b := e.do(c, "GET", "/api/v1/reports?"+q, nil, nil)
		if res.StatusCode != 200 || strings.Contains(b, "Routine notice") || !strings.Contains(b, "Sample decision") {
			t.Errorf("routine comment affected %s", q)
		}
	}
	for _, path := range []string{"/api/v1/reports", "/reports", "/reports.csv"} {
		res, b := e.do(c, "GET", path+"?status=post_closure_activity", nil, nil)
		if res.StatusCode != 200 || !strings.Contains(b, "Routine notice") || strings.Contains(b, "Sample decision") {
			t.Errorf("missing separate activity in %s", path)
		}
		if path == "/reports" && (!strings.Contains(b, "Low confidence") || !strings.Contains(b, "View activity")) {
			t.Error("missing activity label or action")
		}
		if path != "/reports" && (!strings.Contains(b, "post_closure_confidence") || !strings.Contains(b, "comment_after_terminal") || !strings.Contains(b, "low")) {
			t.Errorf("missing activity evidence in %s", path)
		}
	}
}

func TestQueueReadinessSource(t *testing.T) {
	e := newTestEnv(t)
	if err := e.store.RefreshHuntQueue(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	res, b := e.do(e.client(), "GET", "/api/v1/queue", nil, nil)
	var data struct{ Rows, Gated []map[string]any }
	if res.StatusCode != 200 || json.Unmarshal([]byte(b), &data) != nil || len(data.Rows) == 0 {
		t.Fatal("queue fixture empty")
	}
	for _, row := range append(data.Rows, data.Gated...) {
		if v, ok := row["egress_verified"]; !ok || v != nil || row["metadata_ready"] != row["ready"] || row["ready"] == nil {
			t.Fatal("missing distinction between metadata and unknown network access")
		}
	}
	_, page := e.do(e.client(), "GET", "/queue", nil, nil)
	if strings.Contains(page, "Ready to test") || !strings.Contains(page, "Network access unverified") {
		t.Fatal("misleading readiness label")
	}
	if !strings.Contains(page, "data-access-open") || !strings.Contains(page, "queue-access.js") ||
		!strings.Contains(page, `type="file"`) || !strings.Contains(page, "data-access-record-id=") {
		t.Fatal("missing personal, browser-only access record review")
	}
	demo := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if err := demo.store.RefreshHuntQueue(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, copyPage := demo.do(demo.client(), "GET", "/queue", nil, nil)
	if !strings.Contains(copyPage, "Network access unverified") ||
		strings.Contains(copyPage, "data-access-open") || strings.Contains(copyPage, "queue-access.js") ||
		strings.Contains(copyPage, "data-access-record-id=") {
		t.Fatal("public copy exposed the personal record UI or hid the unknown state")
	}
}
