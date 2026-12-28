package gobugfree

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestReportFeedbackFromHTML(t *testing.T) {
	d, ok := parseReportDetailHTML([]byte(`<main data-report-detail>
 <dl><dt>Rejection category</dt><dd>Not verifiable</dd><dt>Points</dt><dd>0</dd><dt>Severity</dt><dd>Medium (claimed)</dd></dl>
 <div role="alert"><span>This report was rejected.</span> Sample unavailable.</div>
 <div data-activity-feed>
 <div data-feed-entry data-feed-kind="submitted"><span class="gbf-feed-title">Submitted</span><span class="gbf-feed-time">Dec 1, 2026 09:04</span></div>
 <div data-feed-entry data-feed-kind="transition"><span class="gbf-feed-title">Status changed from New to Rejected</span><span class="gbf-feed-time">Dec 1, 2026 09:15</span></div>
 <div data-feed-entry data-feed-kind="transition"><span class="gbf-feed-title">Status changed from Rejected to In analysis</span><span class="gbf-feed-time">Dec 2, 2026 10:17</span></div>
 <div data-feed-entry data-feed-kind="transition"><span class="gbf-feed-title">Status unavailable</span><span class="gbf-feed-time">Dec 3, 2026 10:52</span></div>
 </div>
 <div data-report-section="description"><div data-prose><dt>Rejection category</dt><dd>Ignored</dd><p>This report was rejected. Ignored.</p></div></div>
 </main>`))
	if !ok || d.RejectionCategory != "Not verifiable" || !strings.Contains(d.RejectionReason, "Sample unavailable") || strings.Contains(d.RejectionReason, "Ignored") || d.Points == nil || *d.Points != 0 {
		t.Error("missing or untrusted rejection metadata")
	}
	c := newTestClient(t, Options{BaseURL: "https://example.com", Token: "fake"})
	item := reportItemJSON{ID: "rep-1", Status: "rejected", SubmittedAt: "2026-12-01T08:04:04Z", UpdatedAt: "2026-12-03T09:52:43Z"}
	r := c.convertReport(item, nil, false)
	c.applyReportDetail(&r, item, d, platform.ReportSyncOptions{})
	if len(r.Events) != 4 || r.Events[0].To == "rejected" || !strings.EqualFold(r.Events[2].To, "In analysis") || r.Events[3].To == "rejected" || r.Events[2].At.Hour() != 9 {
		t.Errorf("incorrect transition or timezone: %+v", r.Events)
	}
}

func TestReportDetailFeedbackAllowList(t *testing.T) {
	var d reportDetailJSON
	if err := json.Unmarshal([]byte(`{"rejectionCategory":"Unclear","rejectionReason":"Version unclear","triageMode":"managed","points":0,"structuredContent":{"feedback":"Feedback on rating","submitted":{"severity":"high","cvssScore":7.3,"justification":"PRIVATE WRITEUP"},"decided":{"severity":"low","cvssScore":0,"justification":"Final assessment"}},"comments":[{"body":"PRIVATE COMMENT","visibility":"internal"}]}`), &d); err != nil {
		t.Fatal(err)
	}
	raw := string(marshalReportRaw(reportItemJSON{}, &d))
	if strings.Contains(raw, "PRIVATE") || !strings.Contains(raw, "Feedback on rating") || !strings.Contains(raw, "Final assessment") || !strings.Contains(raw, "7.3") {
		t.Fatalf("bad feedback allow-list: %s", raw)
	}
}

func TestMixedPublicReportEvidence(t *testing.T) {
	var d reportDetailJSON
	err := json.Unmarshal([]byte(`{
 "statusHistory":[{"at":"2026-06-01T00:02:00Z","to":"rejected"},{"at":"2026-06-01T00:03:00Z","to":"PRIVATE","private":true}],
 "activity":[{"kind":"transition","at":"2026-06-01T00:02:00Z","to":"rejected"},{"kind":"assignment","at":"2026-06-01T00:04:00Z","body":"assigned"},{"kind":"comment","at":"2026-06-01T00:05:00Z","id":"public-2","body":"follow up"},{"kind":"system","internal":true,"at":"2026-06-01T00:06:00Z","body":"PRIVATE"}],
 "comments":[{"id":"public-1","createdAt":"2026-06-01T00:01:00Z","body":"Seen","attachments":[{"name":"doc.pdf","url":"https://example.com/?sig=PRIVATE","size":0},{"name":"PRIVATE.pdf","isInternal":true}]}],
 "attachments":[{"fileName":"demo.png","contentType":"image/png","size":123,"signedUrl":"PRIVATE"}]
 }`), &d)
	if err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t, Options{BaseURL: "https://example.com", Token: "fake"})
	item := reportItemJSON{ID: "sample-report", Status: "rejected", SubmittedAt: "2026-06-01T00:00:00Z"}
	for _, bodies := range []bool{true, false} {
		r := c.convertReport(item, nil, false)
		c.applyReportDetail(&r, item, d, platform.ReportSyncOptions{IncludeComments: bodies})
		if r.Comments != 2 || len(r.Events) != 4 || r.Events[2].Kind != platform.EventAssignment || len(r.Events[0].Attachments) != 1 || r.Events[0].Attachments[0].Bytes == nil || *r.Events[0].Attachments[0].Bytes != 0 {
			t.Fatal("missing or duplicated public history")
		}
		rendered, _ := json.Marshal(r.Events)
		if strings.Contains(string(rendered)+string(r.Raw), "PRIVATE") || !strings.Contains(string(r.Raw), "demo.png") || (r.Events[0].Body != "") != bodies || r.BodySynced {
			t.Fatal("report sync options or evidence boundary failed")
		}
	}
}

func TestReportHTMLIsNotALoginChallenge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/reports/sample" {
			t.Error("unexpected renewal or unrelated request")
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<main data-report-detail><div><span>Rejection category</span><span>Not verifiable</span></div><div data-rejection-reason>Sample unavailable</div></main>`))
	}))
	defer srv.Close()
	c := newTestClient(t, Options{BaseURL: srv.URL, IDURL: srv.URL, Token: "fake"})
	d, ok, err := c.fetchReportDetail(t.Context(), "sample", true)
	if err != nil || !ok || d.RejectionCategory != "Not verifiable" || d.RejectionReason != "Sample unavailable" {
		t.Fatalf("HTML response was lost: %v", err)
	}
}

func TestAssignmentWithoutRole(t *testing.T) {
	const text = "Case assigned to the sample triage team."
	if !isAssignment("", platform.EventRoleProgram, text) || isAssignment("", platform.EventRoleYou, text) || isAssignment("", platform.EventRoleProgram, "An attachment was assigned to my account.") {
		t.Fatal("misclassified public activity")
	}
}

func TestReportPageStatusLabels(t *testing.T) {
	d, ok := parseReportDetailHTML([]byte(`<main data-report-detail>
 <div data-activity-feed>
 <div data-feed-entry data-feed-id="transition:0" data-feed-kind="transition"><span class="gbf-feed-title">Submitted</span><span class="gbf-feed-time">Dec 1, 2026 09:04</span></div>
 <div data-feed-entry data-feed-id="submitted:0" data-feed-kind="submitted"><span class="gbf-feed-title">Submitted</span><span class="gbf-feed-time">Dec 1, 2026 09:04</span></div>
 <div data-feed-entry data-feed-id="transition:1" data-feed-kind="transition"><span class="gbf-feed-title">Analysis</span><span class="gbf-feed-time">Dec 2, 2026 10:15</span></div>
 <div data-feed-entry data-feed-id="transition:2" data-feed-kind="transition"><span class="gbf-feed-title">Awaiting documentation</span><span class="gbf-feed-time">Dec 2, 2026 10:16</span></div>
 <div data-feed-entry data-feed-id="transition:3" data-feed-kind="transition" data-feed-visibility="internal"><span class="gbf-feed-title">INTERNAL LABEL</span><span class="gbf-feed-time">Dec 2, 2026 10:25</span></div>
 </div></main>`))
	if !ok {
		t.Fatal("missing report")
	}
	c := newTestClient(t, Options{BaseURL: "https://example.com", Token: "fake"})
	item := reportItemJSON{ID: "test", Status: "rejected", SubmittedAt: "2026-12-01T08:04:04Z"}
	r := c.convertReport(item, nil, false)
	c.applyReportDetail(&r, item, d, platform.ReportSyncOptions{})
	if !strings.EqualFold(r.Events[2].To, "Analysis") || strings.Contains(string(r.Raw), "INTERNAL LABEL") || !strings.Contains(string(r.Raw), "Awaiting documentation") {
		t.Error("presentation-only status labels lost or exposed")
	}
}
