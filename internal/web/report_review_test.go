package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func (e *testEnv) addReviewReport(t *testing.T) int64 {
	t.Helper()
	now := e.store.Now()
	r := platform.Report{Key: "sample-review", ProgramName: "Example Team", Title: "Sample decision", State: platform.ReportNotApplicable, RawState: "rejected", SubmittedAt: now.Add(-8 * 24 * time.Hour), Detailed: true, Marker: "sample",
		Raw:            json.RawMessage(`{"status":"rejected","rejectionCategory":"Not verifiable","rejectionReason":"Sample unavailable <unsafe>","points":0,"triageMode":"managed","claimedSeverity":"high","decidedSeverity":"low","feedback":"Rating feedback"}`),
		LastActivityAt: &now,
		Events: []platform.ReportEvent{
			{At: now.Add(-5 * 24 * time.Hour), Kind: platform.EventState, From: "new", To: "rejected"},
			{At: now.Add(-3 * 24 * time.Hour), Kind: platform.EventState, From: "rejected", To: "triaging"},
			{At: now.Add(-2 * 24 * time.Hour), Kind: platform.EventState, From: "triaging", To: "rejected"},
		}}
	if _, err := e.store.SaveReports(context.Background(), "gobugfree", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	rs, err := e.store.MyReports(context.Background(), store.ReportFilter{Platform: "gobugfree"})
	if err != nil || len(rs) != 1 {
		t.Fatalf("reports: %v, err=%v", len(rs), err)
	}
	return rs[0].ID
}

func TestReportReviewReadSurfaces(t *testing.T) {
	e := newTestEnv(t)
	e.addReports(t)
	id := e.addReviewReport(t)
	c := e.client()
	for _, p := range []string{"/api/v1/reports?status=reopened_then_rejected", "/api/v1/reports?needs_retest=true&reopened=true&rejection_reason=verifiable&last_activity_since=2d", "/api/v1/reports?rejection_reason=unavailable", fmt.Sprintf("/api/v1/reports/%d", id), "/reports?status=needs_retest", "/reports?rejection_reason=verifiable", fmt.Sprintf("/reports/%d", id), "/reports.csv?status=all&rejection_reason=unavailable"} {
		res, body := e.do(c, "GET", p, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, "Sample unavailable") || !strings.Contains(body, "Not verifiable") || !strings.Contains(body, "managed") || strings.Contains(body, "Open redirect") {
			t.Errorf("%s failed feedback/filter: HTTP %d", p, res.StatusCode)
		}
		if strings.HasPrefix(p, "/api/") && (!strings.Contains(body, `"reopened_then_rejected": true`) || !strings.Contains(body, `"points": 0`)) {
			t.Errorf("missing decision information %s", p)
		}
		if strings.HasPrefix(p, "/reports") && !strings.Contains(p, ".csv") && strings.Contains(body, "<unsafe>") {
			t.Error("unescaped reason")
		}
	}
	for _, q := range []string{"reopened=maybe", "last_activity_since=yesterday", "updated_since=bad", "needs_retest=true&needs_retest=false"} {
		if res, _ := e.do(c, "GET", "/api/v1/reports?"+q, nil, nil); res.StatusCode != 400 {
			t.Errorf("invalid %s returned %d", q, res.StatusCode)
		}
	}
}

func TestReportRetestFlow(t *testing.T) {
	e := newTestEnv(t)
	id := e.addReviewReport(t)
	c := e.client()
	path := fmt.Sprintf("/reports/%d/retest", id)
	f := url.Values{"revision": {"0"}, "status": {"pending"}}
	res, _ := e.do(c, "POST", path, f, nil)
	if res.StatusCode != 303 || !strings.HasSuffix(res.Header.Get("Location"), "#retest") {
		t.Fatalf("add: %d", res.StatusCode)
	}
	if res, b := e.do(c, "POST", path, f, nil); res.StatusCode != 409 || !strings.Contains(b, "newer review") {
		t.Errorf("conflict: %d", res.StatusCode)
	}
	f.Set("revision", "1")
	f.Set("status", "blocked")
	if res, b := e.do(c, "POST", path, f, nil); res.StatusCode != 400 || !strings.Contains(b, "reason for blocking") {
		t.Errorf("incomplete: %d", res.StatusCode)
	}
	post := func(body string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), "POST", e.srv.URL+"/api/v1"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("review returned HTTP %d, want %d", resp.StatusCode, want)
		}
	}
	post(`{"retest_revision":1,"retest_status":"completed","retest_outcome":"upheld","artex_task_id":"ref-1","target_version":"2.1"}`, 200)
	post(`{"retest_revision":1,"retest_status":"pending"}`, 409)
	post(`{"retest_revision":2,"retest_status":"pending","external_command":true}`, 400)
	post(`{"retest_revision":2,"retest_status":"completed","retest_outcome":"upheld","last_retested_at":"2099-01-01T00:00:00Z"}`, 400)
	if res, b := e.do(c, "GET", "/reports?status=needs_retest", nil, nil); res.StatusCode != 200 || !strings.Contains(b, "No reports in this queue.") || strings.Contains(b, "Sample decision") {
		t.Fatal("pending queue should be empty")
	}
	if res, b := e.do(c, "GET", fmt.Sprintf("/api/v1/reports/%d", id), nil, nil); res.StatusCode != 200 || !strings.Contains(b, `"retest_history"`) || !strings.Contains(b, `"artex_task_id": "ref-1"`) || !strings.Contains(b, `"needs_retest": false`) {
		t.Errorf("missing saved outcome")
	}
}

func TestReportEvidenceRedaction(t *testing.T) {
	e := newTestEnv(t)
	c := e.client()
	now := e.store.Now()
	r := platform.Report{Key: "PRIVATE-KEY", ProgramName: "PRIVATE PROGRAM", Title: "PRIVATE TITLE", State: platform.ReportNotApplicable, RawState: "rejected", SubmittedAt: now.Add(-time.Hour), Detailed: true,
		Raw:        json.RawMessage(`{"rejectionCategory":"Not verifiable","rejectionReason":"404 Not Found https://example.com?secret=PRIVATE","feedback":"PRIVATE AUTH","attachments":[{"name":"PRIVATE.png"}]}`),
		BodySynced: true, Body: "PRIVATE DESCRIPTION", PoC: "PRIVATE REPRODUCTION", Impact: "PRIVATE IMPACT",
		Events: []platform.ReportEvent{{At: now, Kind: platform.EventState, To: "rejected", Origin: "status_history"}, {At: now, Kind: platform.EventCommentProgram, Author: "PRIVATE USER", Body: "PRIVATE REPLY", ExternalID: "PRIVATE", Attachments: []platform.ReportAttachment{{Name: "PRIVATE.txt"}}}}}
	if _, err := e.store.SaveReports(t.Context(), "gobugfree", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	rs, err := e.store.MyReports(t.Context(), store.ReportFilter{})
	if err != nil || len(rs) != 1 {
		t.Fatal(err)
	}
	if _, err = e.store.SaveReportRetest(t.Context(), rs[0].ID, store.ReportRetest{RetestStatus: "blocked", BlockedReason: "PRIVATE SAMPLE", ARTEXTaskID: "PRIVATE-17", ResultSummary: "PRIVATE REPORT"}); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/v1/reports/%d/evidence", rs[0].ID)
	for _, format := range []string{"json", "markdown"} {
		res, b := e.do(c, "GET", path+"?format="+format, nil, nil)
		if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || !strings.Contains(res.Header.Get("Content-Disposition"), "attachment") || strings.Contains(b, "PRIVATE") || strings.Contains(b, "example.com") || !strings.Contains(b, "blocked") || !strings.Contains(b, "404 not found") || !strings.Contains(b, "description") || !strings.Contains(b, "Not verifiable") || !strings.Contains(b, "status_history") {
			t.Fatalf("unsafe or incomplete %s evidence; HTTP %d", format, res.StatusCode)
		}
	}
	if res, _ := e.do(c, "GET", path+"?format=raw", nil, nil); res.StatusCode != 400 {
		t.Error("permitted raw evidence")
	}
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, _ := ro.do(ro.client(), "GET", path, nil, nil); res.StatusCode != 404 {
		t.Error("served evidence on public demo")
	}
}

func TestReportTimelineMixedReplyRoles(t *testing.T) {
	caption := eventView(store.MyReportEvent{Kind: platform.EventState, PlatformLabel: "Awaiting documentation"})
	if caption.Label != "Awaiting documentation" || caption.LabelKey != "" || !caption.IsStatus {
		t.Fatal("unknown status caption lost")
	}
	status := eventView(store.MyReportEvent{Kind: platform.EventState, To: "triaging", Body: "public reply", AuthorRole: platform.EventRoleTriage})
	assignment := eventView(store.MyReportEvent{Kind: platform.EventAssignment, Body: "assigned", AuthorRole: platform.EventRoleTriage})
	if !status.IsStatus || !status.IsReply() || !assignment.IsStatus || assignment.IsReply() {
		t.Fatal("a status with a reply must appear in both filters, a system assignment only in activity")
	}
}
