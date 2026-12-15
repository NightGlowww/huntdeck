package intigriti

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func fetchReports(t *testing.T, c *Client, known map[string]string, maxDetails int) ([]platform.Report, bool, error) {
	t.Helper()
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), known, maxDetails, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	return got, complete, err
}

// Reports come from the web app, newest first, deleted ones left out; the
// codes mean what Intigriti's app says they do; payouts carry the date the
// API says they were paid. Comment bodies and actor usernames/roles are synced;
// write-ups, PoCs, internal notes and IPs are never kept.
func TestFetchReports(t *testing.T) {
	f := &fakeWeb{}
	c := webClient(t, f, func(c *Client) error { return f.giveSSO(c) })
	got, complete, err := fetchReports(t, c, nil, 10)
	if err != nil || !complete {
		t.Fatalf("complete=%v err=%v", complete, err)
	}
	if len(got) != 3 || got[0].Key != "ACME-BBBB2222" || got[1].Key != "ACME-AAAA1111" || got[2].Key != "GLOB-CCCC3333" {
		t.Fatalf("got %d reports, want 3 newest first without the deleted one", len(got))
	}
	ssrf, rate, dup := got[1], got[0], got[2]
	if ssrf.State != platform.ReportResolved || ssrf.RawState != "Archived: Resolved" || ssrf.ProgramHandle != acmeID ||
		ssrf.URL != "https://app.intigriti.com/researcher/submissions/"+acmeID+"/ACME-AAAA1111" {
		t.Errorf("ssrf: %+v", ssrf)
	}
	if ssrf.Severity != platform.SeverityHigh || ssrf.SubmittedSeverity != platform.SeverityMedium || !ssrf.SeverityChanged {
		t.Errorf("ssrf severity %q from %q changed %v", ssrf.Severity, ssrf.SubmittedSeverity, ssrf.SeverityChanged)
	}
	if ssrf.FirstResponseAt == nil || ssrf.FirstResponseAt.Unix() != 1790003600 || ssrf.TriagedAt.Unix() != 1790003700 || ssrf.ClosedAt.Unix() != 1791000000 {
		t.Errorf("ssrf times: response %v triaged %v closed %v", ssrf.FirstResponseAt, ssrf.TriagedAt, ssrf.ClosedAt)
	}
	if ssrf.Comments != 2 || ssrf.WaitingOn != "" {
		t.Errorf("ssrf comments %d waiting %q", ssrf.Comments, ssrf.WaitingOn)
	}
	if len(ssrf.Payments) != 2 || ssrf.Payments[0].Kind != "bounty" || ssrf.Payments[0].Currency != "EUR" || ssrf.Payments[0].PaidAt == nil ||
		ssrf.Payments[0].PaidAt.Unix() != 1790800000 || ssrf.Payments[1].Kind != "bonus" || ssrf.Payments[1].PaidAt != nil {
		t.Errorf("ssrf payments %+v", ssrf.Payments)
	}
	if rate.State != platform.ReportNew || rate.Severity != "" || rate.SeverityLabel != "Undecided" || rate.SubmittedSeverity != platform.SeverityHigh ||
		rate.WaitingOn != "you" || !rate.Unread {
		t.Errorf("rate limit: %+v", rate)
	}
	if dup.State != platform.ReportDuplicate || dup.RawState != "Closed: Duplicate" || dup.ProgramName != "Not in HuntDeck" || dup.DuplicateOf != "GLOB-ORIG0001" {
		t.Errorf("duplicate: %+v", dup)
	}
	// Verify comment bodies, authors, roles, and external IDs on acme1 (sorted by CreatedAt).
	// Note: evt-4 (isInternal=true) and discriminator 10 (no body) are omitted; 2 payouts append EventBounty.
	if len(ssrf.Events) != 8 {
		t.Fatalf("ssrf events len = %d, want 8", len(ssrf.Events))
	}
	wantSSRF := []struct {
		extID, kind, author, role, body string
	}{
		{"evt-1", platform.EventCommentYou, "researcher1", platform.EventRoleYou, "Found SSRF when fetching PDF template."},
		{"evt-2", platform.EventSeverity, "inti-triage", platform.EventRoleTriage, ""},
		{"evt-3", platform.EventState, "inti-triage", platform.EventRoleTriage, ""},
		{"evt-5", platform.EventCommentProgram, "company", platform.EventRoleProgram, "Reproduced and patched on staging."},
		{"evt-6", platform.EventState, "company", platform.EventRoleProgram, ""},
		{"", platform.EventBounty, "", "", ""},
		{"", platform.EventBounty, "", "", ""},
		{"evt-8", platform.EventState, "intigriti-bot", platform.EventRoleBot, ""},
	}
	for i, w := range wantSSRF {
		ev := ssrf.Events[i]
		if ev.ExternalID != w.extID || ev.Kind != w.kind || ev.Author != w.author || ev.AuthorRole != w.role || ev.Body != w.body {
			t.Errorf("ssrf.Events[%d] = %+v, want ext=%q kind=%q author=%q role=%q body=%q",
				i, ev, w.extID, w.kind, w.author, w.role, w.body)
		}
	}
	// Verify catch-all discriminator with body and BOT role on acme2.
	if rate.Comments != 2 || len(rate.Events) != 3 {
		t.Fatalf("rate comments=%d events=%d, want 2 and 3", rate.Comments, len(rate.Events))
	}
	if ev := rate.Events[1]; ev.ExternalID != "evt-202" || ev.Kind != platform.EventCommentProgram || ev.Author != "inti-triage" || ev.AuthorRole != platform.EventRoleTriage || ev.Body != "Please share reproduction headers." {
		t.Errorf("rate.Events[1] = %+v", ev)
	}
	if ev := rate.Events[2]; ev.ExternalID != "evt-203" || ev.Kind != platform.EventCommentProgram || ev.Author != "inti-bot" || ev.AuthorRole != platform.EventRoleBot || ev.Body != "Automated reminder sent." {
		t.Errorf("rate.Events[2] = %+v", ev)
	}
	for _, r := range got {
		b, _ := json.Marshal(r)
		if s := string(b); strings.Contains(s, "NEVER") || strings.Contains(s, "hunter") || strings.Contains(s, "triager") || strings.Contains(s, "192.0.2.1") || strings.Contains(s, "WRITE-UP THAT MUST NEVER BE STORED") {
			t.Errorf("%s keeps text it mustn't: %s", r.Key, s)
		}
	}

	// Unchanged reports aren't read again.
	known := map[string]string{}
	for _, r := range got {
		known[r.Key] = r.Marker
	}
	f.mu.Lock()
	f.hits = map[string]int{}
	f.mu.Unlock()
	if _, _, err := fetchReports(t, c, known, 10); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, n := range f.hits {
		if strings.Contains(k, "/submissions/") || strings.Contains(k, "payouts") {
			t.Errorf("unchanged run asked %s %d times", k, n)
		}
	}
}

// Without the web login there are no reports to read.
func TestFetchReportsNeedsLogin(t *testing.T) {
	c, err := New(Options{Token: token})
	if err != nil {
		t.Fatal(err)
	}
	if c.ReportsConfigured() {
		t.Error("configured without a web login")
	}
	if _, err := c.FetchReports(context.Background(), nil, 10, nil); err == nil {
		t.Error("no error without a web login")
	}
}

func TestFetchReportsWithBodyAndCommentsOptions(t *testing.T) {
	f := &fakeWeb{}
	c := webClient(t, f, func(c *Client) error { return f.giveSSO(c) })

	ctxBody := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: true,
	})
	var got []platform.Report
	complete, err := c.FetchReports(ctxBody, nil, 10, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	if err != nil || !complete {
		t.Fatalf("complete=%v err=%v", complete, err)
	}
	var ssrf platform.Report
	for _, r := range got {
		if r.Key == "ACME-AAAA1111" {
			ssrf = r
		}
		b, _ := json.Marshal(r)
		if s := string(b); strings.Contains(s, "192.0.2.1") || strings.Contains(s, "NEVER internal triage note") || strings.Contains(s, "triager") || strings.Contains(s, "hunter") {
			t.Errorf("%s leaked PII or internal note even with IncludeBody: %s", r.Key, s)
		}
	}
	if !ssrf.BodySynced || ssrf.Body != "WRITE-UP THAT MUST NEVER BE STORED" || ssrf.PoC != "NEVER" || ssrf.Impact != "NEVER" {
		t.Fatalf("ssrf write-up = synced:%v body:%q poc:%q impact:%q", ssrf.BodySynced, ssrf.Body, ssrf.PoC, ssrf.Impact)
	}

	ctxNoComments := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: false,
	})
	var gotNoComments []platform.Report
	if _, err := c.FetchReports(ctxNoComments, nil, 10, func(_ context.Context, rs []platform.Report) error {
		gotNoComments = append(gotNoComments, rs...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range gotNoComments {
		if r.Key == "ACME-AAAA1111" {
			if r.Comments == 0 {
				t.Error("expected comment count preserved when IncludeComments=false")
			}
			for _, ev := range r.Events {
				if ev.Body != "" {
					t.Errorf("event %q retained body %q when IncludeComments=false", ev.ExternalID, ev.Body)
				}
			}
		}
	}
}

func TestAddSubmissionDetailStructuredReportArray(t *testing.T) {
	raw := `{
		"id": "WATERLINK-C2GRPISF",
		"report": [
			{"type": "section", "title": "Summary", "text": "Reflected XSS in Loading.aspx"},
			{"type": "qa", "question": "Steps to reproduce", "answer": ["Open URL", "Observe alert(1)"]}
		],
		"poc": ["GET /Loading.aspx?q=<script>alert(1)</script>"],
		"impact": {"description": "Session theft via XSS"}
	}`
	var d submissionDetailJSON
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("unmarshal structured detail: %v", err)
	}
	var r platform.Report
	addSubmissionDetail(&r, d, nil, platform.ReportSyncOptions{IncludeBody: true})
	if !r.BodySynced {
		t.Fatal("expected BodySynced=true")
	}
	wantBody := "Summary\nReflected XSS in Loading.aspx\n\nSteps to reproduce\nOpen URL\n\nObserve alert(1)"
	if r.Body != wantBody {
		t.Errorf("Body = %q, want %q", r.Body, wantBody)
	}
	if r.PoC != "GET /Loading.aspx?q=<script>alert(1)</script>" {
		t.Errorf("PoC = %q", r.PoC)
	}
	if r.Impact != "Session theft via XSS" {
		t.Errorf("Impact = %q", r.Impact)
	}
}
