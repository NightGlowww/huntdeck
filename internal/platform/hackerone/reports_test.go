package hackerone

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func (f *fakeAPI) reportRoutes() {
	f.override["/hackers/me/reports"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page[number]") == "2" {
			f.fixture(w, "reports_page2.json")
			return
		}
		f.fixture(w, "reports_page1.json")
	}
	f.override["/hackers/reports/5001"] = func(w http.ResponseWriter, _ *http.Request) { f.fixture(w, "report_5001.json") }
	f.override["/hackers/reports/5002"] = func(w http.ResponseWriter, _ *http.Request) { f.fixture(w, "report_5002.json") }
	f.override["/hackers/reports/5000"] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data": {"id": "5000", "relationships": {"activities": {"data": [
			{"type": "activity-bug-duplicate", "attributes": {"created_at": "2026-01-20T10:00:00.000Z", "internal": false,
				"message": "Duplicate of #4999.", "original_report_id": 4999}}]}}}}`))
	}
	f.override["/hackers/payments/earnings"] = func(w http.ResponseWriter, _ *http.Request) { f.fixture(w, "earnings.json") }
}

func fetchAll(t *testing.T, c *Client, known map[string]string, maxDetails int) ([]platform.Report, bool, error) {
	t.Helper()
	var got []platform.Report
	complete, err := c.FetchReports(context.Background(), known, maxDetails, func(_ context.Context, rs []platform.Report) error {
		got = append(got, rs...)
		return nil
	})
	return got, complete, err
}

// Every page is listed, newest first; details give the timeline, the
// severity submitted, comments and who spoke last; earnings give money in
// the currency awarded. Comment bodies, authors, roles and external IDs are
// synced while write-ups, internal notes, emails and IPs are never kept.
func TestFetchReports(t *testing.T) {
	f := newFakeAPI(t)
	f.reportRoutes()
	c := f.client(t, "user", "token")
	got, complete, err := fetchAll(t, c, nil, 10)
	if err != nil || !complete {
		t.Fatalf("complete=%v err=%v", complete, err)
	}
	if len(got) != 3 || got[0].Key != "5002" || got[1].Key != "5001" || got[2].Key != "5000" {
		t.Fatalf("reports %v, want 5002, 5001, 5000", keysOf(got))
	}
	xss, redirect, dup := got[1], got[0], got[2]
	if xss.State != platform.ReportResolved || xss.ProgramHandle != "acme" || xss.URL != "https://hackerone.com/reports/5001" {
		t.Errorf("xss: %+v", xss)
	}
	if xss.Severity != platform.SeverityHigh || xss.SubmittedSeverity != platform.SeverityMedium || !xss.SeverityChanged {
		t.Errorf("xss severity %q submitted %q changed %v, want high from medium", xss.Severity, xss.SubmittedSeverity, xss.SeverityChanged)
	}
	if xss.TriagedAt == nil || xss.TriagedAt.Format("01-02 15") != "02-02 09" {
		t.Errorf("triaged %v, want the first pending-program-review", xss.TriagedAt)
	}
	if xss.Comments != 2 || xss.WaitingOn != "" || !xss.Detailed {
		t.Errorf("xss comments %d waiting %q detailed %v", xss.Comments, xss.WaitingOn, xss.Detailed)
	}
	if !xss.PaymentsKnown || len(xss.Payments) != 3 {
		t.Fatalf("payments %+v", xss.Payments)
	}
	if p := xss.Payments[0]; p.Kind != "bounty" || p.Amount != 920 || p.Currency != "EUR" {
		t.Errorf("bounty %+v, want 920 EUR as awarded", p)
	}
	if p := xss.Payments[2]; p.Kind != "retest" || p.Amount != 50 || p.Currency != "USD" {
		t.Errorf("retest %+v", p)
	}
	if redirect.State != platform.ReportNew || redirect.WaitingOn != "you" || redirect.SubmittedSeverity != platform.SeverityLow || redirect.SeverityChanged {
		t.Errorf("redirect: %+v", redirect)
	}
	if dup.State != platform.ReportDuplicate || dup.Severity != "" || len(dup.Payments) != 0 || !dup.PaymentsKnown {
		t.Errorf("duplicate: %+v", dup)
	}
	if dup.DuplicateOf != "4999" || dup.Original != nil {
		t.Errorf("duplicate of %q, original %+v: want 4999 from the API and nothing more without the website login", dup.DuplicateOf, dup.Original)
	}
	// Verify comment bodies, authors, roles, and external IDs on 5001 (sorted by CreatedAt).
	if len(xss.Events) != 8 {
		t.Fatalf("xss events len = %d, want 8 (internal note excluded)", len(xss.Events))
	}
	wantXSS := []struct {
		extID, kind, author, role, body string
	}{
		{"1", platform.EventState, "researcher1", platform.EventRoleYou, ""},
		{"2", platform.EventCommentProgram, "h1_triage", platform.EventRoleTriage, "Reproduced on staging; escalating to program."},
		{"3", platform.EventState, "h1_triage", platform.EventRoleTriage, "Sending to Acme team."},
		{"4", platform.EventSeverity, "h1_triage", platform.EventRoleTriage, "Updated rating to high."},
		{"6", platform.EventState, "Acme Security", platform.EventRoleProgram, ""},
		{"5", platform.EventCommentYou, "researcher1", platform.EventRoleYou, "Thanks, here is a follow-up note."},
		{"7", platform.EventBounty, "acme_sec", platform.EventRoleProgram, "Rewarding valid XSS."},
		{"8", platform.EventState, "acme_sec", platform.EventRoleProgram, ""},
	}
	for i, w := range wantXSS {
		ev := xss.Events[i]
		if ev.ExternalID != w.extID || ev.Kind != w.kind || ev.Author != w.author || ev.AuthorRole != w.role || ev.Body != w.body {
			t.Errorf("xss.Events[%d] = %+v, want ext=%q kind=%q author=%q role=%q body=%q",
				i, ev, w.extID, w.kind, w.author, w.role, w.body)
		}
	}
	// Verify catch-all activity and bot role on 5002.
	if redirect.Comments != 2 || len(redirect.Events) != 3 {
		t.Fatalf("redirect comments=%d events=%d, want 2 and 3", redirect.Comments, len(redirect.Events))
	}
	if ev := redirect.Events[0]; ev.ExternalID != "20" || ev.Author != "acme_sec" || ev.AuthorRole != platform.EventRoleProgram || ev.Body != "Can you share the exact payload?" {
		t.Errorf("redirect.Events[0] = %+v", ev)
	}
	if ev := redirect.Events[1]; ev.ExternalID != "21" || ev.Author != "Acme Sec" || ev.AuthorRole != platform.EventRoleProgram || ev.Body != "Please attach the redirect URL." {
		t.Errorf("redirect.Events[1] = %+v", ev)
	}
	if ev := redirect.Events[2]; ev.ExternalID != "22" || ev.Kind != platform.EventCommentProgram || ev.Author != "hackerone-bot" || ev.AuthorRole != platform.EventRoleBot || ev.Body != "Automated reminder: awaiting researcher response." {
		t.Errorf("redirect.Events[2] = %+v", ev)
	}
	for _, r := range got {
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "NEVER") || strings.Contains(string(b), "WRITE-UP THAT MUST NEVER BE STORED") {
			t.Errorf("report %s keeps text it mustn't: %s", r.Key, b)
		}
	}

	// A second run reads details only for reports whose marker moved, and
	// at most maxDetails of them.
	known := map[string]string{}
	for _, r := range got {
		known[r.Key] = r.Marker
	}
	known["5000"] = "old"
	f.hits = map[string]int{}
	again, _, err := fetchAll(t, c, known, 10)
	if err != nil || len(again) != 3 {
		t.Fatal(err)
	}
	if f.hits["/hackers/reports/5001"]+f.hits["/hackers/reports/5002"] != 0 || f.hits["/hackers/reports/5000"] != 1 {
		t.Errorf("detail requests %v, want only 5000's", f.hits)
	}
	f.hits = map[string]int{}
	capped, _, _ := fetchAll(t, c, nil, 1)
	if f.hits["/hackers/reports/5002"] != 1 || f.hits["/hackers/reports/5001"]+f.hits["/hackers/reports/5000"] != 0 || capped[1].Detailed {
		t.Errorf("capped run read %v, want the newest only", f.hits)
	}
}

// A bot is told by its username.
func TestBots(t *testing.T) {
	for u, want := range map[string]bool{"hackerone-agent": true, "acme-bot": true, "Acme_Bot": true, "abbot": false, "bot-hunter": false, "": false} {
		if isBot(u) != want {
			t.Errorf("isBot(%q) = %v", u, !want)
		}
	}
}

// Comments are the program's unless the reporter or the account itself made
// them: on a report shared with the user, someone else is the reporter.
func TestCommentAuthors(t *testing.T) {
	const comment = `{"type": "activity-comment", "attributes": {"created_at": "2026-02-0%dT08:00:00.000Z"}, "relationships": {"actor": {"data": {"id": %q, "attributes": {"username": %q}}}}}`
	var d reportJSON
	if err := json.Unmarshal([]byte(`{"relationships": {"reporter": {"data": {"id": "77"}}, "activities": {"data": [`+
		fmt.Sprintf(comment, 1, "77", "cohunter")+","+fmt.Sprintf(comment, 2, "78", "Me")+","+fmt.Sprintf(comment, 3, "88", "triage")+","+fmt.Sprintf(comment, 4, "89", "hackerone-agent")+`]}}}`), &d); err != nil {
		t.Fatal(err)
	}
	for account, want := range map[string]string{
		"me": "comment_you comment_you comment_program comment_program:automated",
		"":   "comment_you comment_program comment_program comment_program:automated",
	} {
		var r platform.Report
		addReportDetail(&r, d, account, platform.ReportSyncOptions{})
		var kinds []string
		for _, e := range r.Events {
			k := e.Kind
			if e.From != "" {
				k += ":" + e.From
			}
			kinds = append(kinds, k)
		}
		if got := strings.Join(kinds, " "); got != want {
			t.Errorf("account %q: %s, want %s", account, got, want)
		}
	}
}

// A failed list page fails the run (not complete); a failed detail or
// earnings read still saves the listing and says why.
func TestFetchReportsFailures(t *testing.T) {
	f := newFakeAPI(t)
	f.reportRoutes()
	f.override["/hackers/me/reports"] = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page[number]") == "2" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		f.fixture(w, "reports_page1.json")
	}
	c := f.client(t, "user", "token")
	if got, complete, err := fetchAll(t, c, nil, 10); err == nil || complete || len(got) != 0 {
		t.Errorf("list failure: %d reports complete=%v err=%v", len(got), complete, err)
	}

	f2 := newFakeAPI(t)
	f2.reportRoutes()
	f2.override["/hackers/reports/5002"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	f2.override["/hackers/payments/earnings"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	got, complete, err := fetchAll(t, f2.client(t, "user", "token"), nil, 10)
	if err == nil || !complete || len(got) != 3 {
		t.Fatalf("detail failure: %d reports complete=%v err=%v", len(got), complete, err)
	}
	for _, r := range got {
		if r.Detailed || r.PaymentsKnown {
			t.Errorf("report %s detailed=%v payments=%v after the failures", r.Key, r.Detailed, r.PaymentsKnown)
		}
	}
}

func keysOf(rs []platform.Report) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Key)
	}
	return out
}

func TestFetchReportsWithBodyAndCommentsOptions(t *testing.T) {
	f := newFakeAPI(t)
	f.reportRoutes()
	c := f.client(t, "user", "token")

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
	var xss platform.Report
	for _, r := range got {
		if r.Key == "5001" {
			xss = r
		}
		b, _ := json.Marshal(r)
		if strings.Contains(string(b), "NEVER internal") || strings.Contains(string(b), "NEVER@example.com") {
			t.Errorf("report %s leaked internal/email even with IncludeBody: %s", r.Key, string(b))
		}
	}
	if !xss.BodySynced || xss.Body != "WRITE-UP THAT MUST NEVER BE STORED" {
		t.Fatalf("xss write-up = synced:%v body:%q", xss.BodySynced, xss.Body)
	}

	ctxNoComments := platform.WithReportSyncOptions(context.Background(), platform.ReportSyncOptions{
		IncludeBody:     true,
		IncludeComments: false,
	})
	var noComments []platform.Report
	if _, err := c.FetchReports(ctxNoComments, nil, 10, func(_ context.Context, rs []platform.Report) error {
		noComments = append(noComments, rs...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range noComments {
		if r.Key == "5001" {
			for _, ev := range r.Events {
				if ev.Body != "" {
					t.Errorf("5001 retained comment body %q when IncludeComments=false", ev.Body)
				}
			}
		}
	}
}

// With the website login, a duplicate whose details are read gets what
// the website shows about its original; when that can't be read, the
// report's marker is cleared so the next run tries again.
func TestDuplicateOriginals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		info  any
		fail  bool
		want  *platform.ReportOriginal
		retry bool
	}{
		{name: "rated", info: map[string]any{"_id": "4999", "severity_rating": "critical", "severity_score": 9.1,
			"submitted_at": "2026-01-02T03:04:05.000Z", "substate": "triaged", "title": "NEVER keep this"},
			want: &platform.ReportOriginal{Severity: platform.SeverityCritical, SeverityFrom: platform.OriginalFromPlatform,
				State: platform.ReportAccepted}},
		{name: "not rated", info: map[string]any{"_id": "4999", "severity_rating": nil, "submitted_at": "2026-01-02T03:04:05.000Z",
			"substate": "informative"},
			want: &platform.ReportOriginal{SeverityFrom: platform.OriginalFromPlatform, State: platform.ReportInformative}},
		{name: "none shown", info: nil},
		{name: "website fails", fail: true, retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			api := newFakeAPI(t)
			api.reportRoutes()
			site := newFakeSite(t)
			site.fail = tc.fail
			site.extra = func(query string, vars map[string]any, signedIn bool) (any, bool) {
				if !strings.Contains(query, "duplicate_information") {
					return nil, false
				}
				if id, _ := vars["id"].(float64); id != 5000 {
					t.Errorf("original asked of report %v, want the duplicate 5000 only", vars["id"])
				}
				return map[string]any{"data": map[string]any{"me": map[string]any{"id": "x"},
					"report": map[string]any{"duplicate_information": tc.info}}}, true
			}
			logins := 0
			c := webClient(t, api, site, &logins, nil)
			got, _, err := fetchAll(t, c, nil, 10)
			if (err != nil) != tc.retry {
				t.Fatalf("err %v", err)
			}
			dup := got[2]
			if tc.retry {
				if dup.Marker != "" || dup.Original != nil {
					t.Errorf("failed original: marker %q original %+v, want the marker cleared", dup.Marker, dup.Original)
				}
				return
			}
			if dup.Marker == "" || dup.DuplicateOf != "4999" {
				t.Errorf("marker %q duplicate of %q", dup.Marker, dup.DuplicateOf)
			}
			if tc.want == nil {
				if dup.Original != nil {
					t.Errorf("original %+v, want none", dup.Original)
				}
				return
			}
			o := dup.Original
			if o == nil || o.Severity != tc.want.Severity || o.SeverityFrom != tc.want.SeverityFrom || o.State != tc.want.State ||
				o.SubmittedAt == nil || o.SubmittedAt.Format("2006-01-02 15:04") != "2026-01-02 03:04" {
				t.Fatalf("original %+v, want %+v submitted 2026-01-02 03:04", o, tc.want)
			}
			if tc.want.Severity != "" && (o.CVSS == nil || *o.CVSS != 9.1) {
				t.Errorf("cvss %v, want 9.1", o.CVSS)
			}
			if b, _ := json.Marshal(dup); strings.Contains(string(b), "NEVER") {
				t.Errorf("keeps the original's title: %s", b)
			}
		})
	}
}
