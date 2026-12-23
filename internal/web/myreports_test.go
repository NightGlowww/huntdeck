package web

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

func (e *testEnv) addReports(t *testing.T) []store.MyReport {
	t.Helper()
	ctx := context.Background()
	now := e.store.Now()
	_, err := e.store.SaveReports(ctx, "fake", []platform.Report{
		{Key: "r1", ProgramHandle: "acme", Title: "Stored <b>XSS</b> on example.com", URL: "https://example.com/r1", State: platform.ReportResolved,
			RawState: "resolved", Severity: platform.SeverityHigh, SubmittedSeverity: platform.SeverityMedium, SeverityChanged: true,
			SubmittedAt: now.Add(-40 * 24 * time.Hour), Detailed: true, PaymentsKnown: true, Marker: "m",
			Payments: []platform.ReportPayment{{Kind: "bounty", Amount: 1500, Currency: "USD", AwardedAt: now.Add(-10 * 24 * time.Hour)}},
			Events:   []platform.ReportEvent{{At: now.Add(-39 * 24 * time.Hour), Kind: platform.EventState, To: "triaged"}}},
		{Key: "r2", ProgramName: "Somewhere Else", Title: "Open redirect", State: platform.ReportNew, WaitingOn: "you",
			SubmittedAt: now.Add(-20 * 24 * time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	rs, err := e.store.MyReports(ctx, store.ReportFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// The list shows each report escaped, with what needs the user, and its
// filters narrow it; a report's page shows its timeline and earnings.
func TestReportsPages(t *testing.T) {
	e := newTestEnv(t)
	rs := e.addReports(t)
	c := e.client()
	res, body := e.do(c, "GET", "/reports", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	// Open reports by default, as Programs keeps to open programs.
	if strings.Contains(body, "Stored &lt;b&gt;XSS") || !strings.Contains(body, "1 open report") {
		t.Error("the list doesn't keep to open reports by default")
	}
	// Sub-nav, distribution bar, status segmented switcher, and "View all" escape hatch.
	for _, want := range []string{
		`class="seg rsubnav"`,
		`href="/reports/analytics">Analytics</a>`,
		`href="/standing"`,
		`class="rdist-bar"`,
		`href="/reports?status=valid"`,
		`href="/reports?platform=fake&amp;status=all"`,
		`class="seg rstatus-segs"`,
		`href="/reports?status=all">View all 2 reports →</a>`,
		`class="rtitle-row"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/reports lacks %q", want)
		}
	}
	if strings.Contains(body, `href="/reports/standing">Standing</a>`) || strings.Contains(body, `href="/reports/standing"`) {
		t.Error("/reports should no longer contain /reports/standing link in sub-nav")
	}
	if strings.Contains(body, `class="tb-btn" href="/reports/analytics"`) {
		t.Error("/reports topbar-actions still has redundant Analytics button")
	}
	if strings.Contains(body, "{{.") || strings.Contains(body, "{{$") {
		t.Error("/reports leaked raw template syntax into rendered HTML")
	}
	// Latest activity first by default.
	if !strings.Contains(body, `class="sort on" href="/reports?rev=1&amp;sort=activity">Activity`) {
		t.Error("the list isn't sorted by latest activity by default")
	}
	_, body = e.do(c, "GET", "/reports?status=all", nil, nil)
	for _, want := range []string{"Stored &lt;b&gt;XSS&lt;/b&gt; on example.com", "Open redirect", "needs you", "Somewhere Else",
		`href="/programs/fake/acme"`, "$1.5k", `class="sev medium was"`} {
		if !strings.Contains(body, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	if strings.Contains(body, "<b>XSS</b>") {
		t.Error("a title isn't escaped")
	}
	_, body = e.do(c, "GET", "/reports?status=you", nil, nil)
	if strings.Contains(body, "Stored &lt;b&gt;") || !strings.Contains(body, "Open redirect") {
		t.Error("Needs you shows the wrong reports")
	}
	_, body = e.do(c, "GET", "/reports?status=paid&q=xss", nil, nil)
	if !strings.Contains(body, "Stored &lt;b&gt;") || strings.Contains(body, "Open redirect") {
		t.Error("paid + search shows the wrong reports")
	}
	var paid store.MyReport
	for _, r := range rs {
		if r.Key == "r1" {
			paid = r
		}
	}
	res, body = e.do(c, "GET", "/reports/"+strconv.FormatInt(paid.ID, 10), nil, nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(body, "State: triaged") || !strings.Contains(body, "$1.5k") {
		t.Errorf("report page: %d", res.StatusCode)
	}
	if res, _ := e.do(c, "GET", "/reports/999999", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("missing report: %d", res.StatusCode)
	}

	// Empty state offers a direct link to add a manual report.
	empty := newTestEnv(t)
	_, emptyBody := empty.do(empty.client(), "GET", "/reports", nil, nil)
	if !strings.Contains(emptyBody, `href="/reports/new"`) || !strings.Contains(emptyBody, "No reports yet.") {
		t.Error("empty /reports state does not show concise empty state with add-report link")
	}
}

// Snooze, mute, edit (kept over syncs), and a report added by hand.
func TestReportActions(t *testing.T) {
	e := newTestEnv(t)
	rs := e.addReports(t)
	c := e.client()
	var open store.MyReport
	for _, r := range rs {
		if r.Key == "r2" {
			open = r
		}
	}
	id := strconv.FormatInt(open.ID, 10)
	h := http.Header{"Origin": {e.srv.URL}}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/snooze", url.Values{"days": {"7"}}, h); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("snooze: %d", res.StatusCode)
	}
	if r, _ := e.store.MyReportByID(context.Background(), open.ID); r.SnoozedUntil == nil {
		t.Error("not snoozed")
	}
	if _, body := e.do(c, "GET", "/reports?status=you", nil, nil); strings.Contains(body, "Open redirect") {
		t.Error("a snoozed report still needs you")
	}
	e.do(c, "POST", "/reports/"+id+"/mute", url.Values{"muted": {"1"}}, h)
	if r, _ := e.store.MyReportByID(context.Background(), open.ID); !r.Muted {
		t.Error("not muted")
	}

	form := url.Values{"title": {"Open redirect on login"}, "program": {"Somewhere Else"}, "url": {""}, "state": {"duplicate"},
		"severity": {""}, "submitted_severity": {"low"}, "submitted": {open.SubmittedAt.In(time.UTC).Format(time.DateOnly)}}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/edit", form, h); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit: %d", res.StatusCode)
	}
	r, _ := e.store.MyReportByID(context.Background(), open.ID)
	if r.Title != "Open redirect on login" || r.State != platform.ReportDuplicate || !r.Edits["title"] || r.Edits["program_name"] {
		t.Errorf("after edit: %+v", r)
	}
	bad := url.Values{"title": {"x"}, "state": {"nope"}, "submitted": {"2026-01-01"}}
	if res, body := e.do(c, "POST", "/reports/"+id+"/edit", bad, h); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, "Choose a state") {
		t.Errorf("bad edit: %d", res.StatusCode)
	}

	// A payment the platform doesn't show, added to the synced report: kept
	// as added by hand, and shown so.
	form.Set("pay_kind_0", "other")
	form.Set("pay_amount_0", "4,500")
	form.Set("pay_currency_0", "usd")
	form.Set("pay_date_0", "2026-08-05")
	if res, _ := e.do(c, "POST", "/reports/"+id+"/edit", form, h); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit with a payment: %d", res.StatusCode)
	}
	r, _ = e.store.MyReportByID(context.Background(), open.ID)
	var hand []store.MyPayment
	for _, p := range r.Payments {
		if p.ByHand() {
			hand = append(hand, p)
		}
	}
	if len(hand) != 1 || hand[0].Amount != 4500 || hand[0].Currency != "USD" || hand[0].Kind != "other" {
		t.Errorf("hand-added payments %+v", hand)
	}
	if _, body := e.do(c, "GET", "/reports/"+id, nil, nil); !strings.Contains(body, "added by you") {
		t.Error("the report page doesn't say the payment was added by hand")
	}
	if _, body := e.do(c, "GET", "/reports/"+id+"/edit", nil, nil); !strings.Contains(body, "data-info-tip") || !strings.Contains(body, `value="4500"`) {
		t.Error("the edit form doesn't offer the hand-added payment back")
	}

	add := url.Values{"platform": {"independent"}, "program": {"Example Corp"}, "title": {"SQLi"}, "state": {"resolved"},
		"severity": {"critical"}, "submitted_severity": {"critical"}, "submitted": {"2026-02-01"}, "closed": {"2026-02-10"},
		"pay_kind_0": {"bounty"}, "pay_amount_0": {"2,000"}, "pay_currency_0": {"eur"}, "pay_date_0": {"2026-02-12"}}
	res, _ := e.do(c, "POST", "/reports/new", add, h)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add: %d", res.StatusCode)
	}
	all, _ := e.store.MyReports(context.Background(), store.ReportFilter{Platform: "independent"})
	if len(all) != 1 || all[0].Source != store.ReportByHand || len(all[0].Payments) != 1 || all[0].Payments[0].Amount != 2000 ||
		all[0].Payments[0].Currency != "EUR" || all[0].ClosedAt == nil {
		t.Fatalf("added: %+v", all)
	}
	if res, _ := e.do(c, "POST", "/reports/"+strconv.FormatInt(all[0].ID, 10)+"/delete", url.Values{}, h); res.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", res.StatusCode)
	}
	if res, _ := e.do(c, "POST", "/reports/"+id+"/delete", url.Values{}, h); res.StatusCode != http.StatusNotFound {
		t.Errorf("deleting a synced report: %d", res.StatusCode)
	}
}

// A read-only copy never serves the user's reports: Reports and Analytics
// are a tour (a picture with made-up reports), everything else a 404.
func TestReportsHiddenReadOnly(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	c := e.client()
	for p, shot := range map[string]string{"/reports": "tour/reports.webp", "/reports/analytics": "tour/analytics.webp", "/standing": "tour/analytics.webp", "/reports/standing": "tour/analytics.webp"} {
		res, body := e.do(c, "GET", p, nil, nil)
		if res.StatusCode != http.StatusOK || !strings.Contains(body, shot) || !strings.Contains(body, "made-up") || strings.Contains(body, "<table") {
			t.Errorf("%s in a read-only copy: %d, not the tour", p, res.StatusCode)
		}
	}
	for _, p := range []string{"/reports/1", "/reports/new", "/reports.csv", "/api/v1/reports", "/api/v1/reports/analytics"} {
		if res, _ := e.do(c, "GET", p, nil, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d in a read-only copy", p, res.StatusCode)
		}
	}
	for _, p := range []string{"/standing/refresh", "/reports/standing/refresh"} {
		if res, _ := e.do(c, "POST", p, url.Values{}, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s in read-only copy: %d, want 404", p, res.StatusCode)
		}
	}
	if res, _ := e.do(c, "POST", "/reports", url.Values{}, nil); res.StatusCode == http.StatusOK {
		t.Error("a read-only copy takes a POST to Reports")
	}
	if _, body := e.do(c, "GET", "/programs", nil, nil); !strings.Contains(body, `href="/reports"`) || !strings.Contains(body, `href="/standing"`) {
		t.Error("a read-only copy's sidebar has no Reports/Standing tour")
	}
}

// A program's Overview shows the user's reports to it, and links to them
// in Reports, which narrows to the program; a read-only copy shows none.
func TestProgramYourReports(t *testing.T) {
	e := newTestEnv(t)
	rs := e.addReports(t)
	var prog, other int64
	for _, r := range rs {
		if r.ProgramID != nil {
			prog = *r.ProgramID
		} else {
			other = r.ID
		}
	}
	c := e.client()
	_, body := e.do(c, "GET", "/programs/fake/acme", nil, nil)
	all := "/reports?program=" + strconv.FormatInt(prog, 10) + "&status=all"
	for _, want := range []string{`class="panel pmine"`, "Stored &lt;b&gt;XSS&lt;/b&gt; on example.com", "$1.5k",
		`href="` + strings.ReplaceAll(all, "&", "&amp;") + `"`} {
		if !strings.Contains(body, want) {
			t.Errorf("program page lacks %q", want)
		}
	}
	if strings.Contains(body, `href="/reports/`+strconv.FormatInt(other, 10)+`"`) {
		t.Error("program page lists another program's report")
	}
	if _, body := e.do(c, "GET", "/programs/fake/acme?tab=scope", nil, nil); strings.Contains(body, "pmine") {
		t.Error("Your reports shows beyond the Overview")
	}
	_, body = e.do(c, "GET", all, nil, nil)
	if !strings.Contains(body, "Stored &lt;b&gt;") || strings.Contains(body, "Open redirect") || !strings.Contains(body, "1 report") {
		t.Error("Reports doesn't narrow to the program")
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	ro.addReports(t)
	if _, body := ro.do(ro.client(), "GET", "/programs/fake/acme", nil, nil); strings.Contains(body, "pmine") || strings.Contains(body, "Stored &lt;b&gt;") {
		t.Error("a read-only copy shows the user's reports on a program page")
	}
}

// The API lists the user's reports with the page's filters, and their
// numbers; a read-only copy serves neither, nor lists them on the API page.
func TestReportsAPI(t *testing.T) {
	e := newTestEnv(t)
	e.addReports(t)
	c := e.client()
	_, body := e.do(c, "GET", "/api/v1/reports?status=paid", nil, nil)
	var list apiMyReportListJSON
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	if list.Total != 1 || len(list.Reports) != 1 || list.Reports[0].Key != "r1" || !list.Reports[0].Program.Known ||
		len(list.Reports[0].Earned) != 1 || list.Reports[0].Earned[0].Amount != 1500 || list.Reports[0].Agreement != "upgraded" {
		t.Errorf("paid reports: %+v", list)
	}
	_, body = e.do(c, "GET", "/api/v1/reports?status=you", nil, nil)
	if err := json.Unmarshal([]byte(body), &list); err != nil || list.Total != 1 || !list.Reports[0].NeedsYou || list.Reports[0].Program.Known {
		t.Errorf("needs you: %+v", list)
	}
	_, body = e.do(c, "GET", "/api/v1/reports/analytics", nil, nil)
	var a apiReportsAnalyticsJSON
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err)
	}
	if a.Reports != 2 || a.Valid != 1 || a.MainCurrency != "USD" || a.Acceptance == nil || *a.Acceptance != 1 || a.Range.Key != "all" || a.Range.From != nil {
		t.Errorf("analytics: %+v", a)
	}

	if res, body := e.do(c, "GET", "/api", nil, nil); res.StatusCode != http.StatusOK || !strings.Contains(body, "/api/v1/reports/analytics") {
		t.Error("the API page doesn't list the reports endpoints")
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	rc := ro.client()
	for _, p := range []string{"/api/v1/reports", "/api/v1/reports/analytics"} {
		if res, _ := ro.do(rc, "GET", p, nil, nil); res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d in a read-only copy", p, res.StatusCode)
		}
	}
	if _, body := ro.do(rc, "GET", "/api", nil, nil); strings.Contains(body, "/api/v1/reports") || strings.Contains(body, "Your reports") {
		t.Error("a read-only copy's API page lists the reports endpoints")
	}
}

// Settings › Polling has a switch for reading the user's reports on a
// platform that can, saved with the rest of the platform's row.
func TestReportsSwitch(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) { d.Platforms[0].Reports = func() bool { return true } })
	e.addReports(t)
	c := e.client()
	_, body := e.do(c, "GET", "/settings", nil, nil)
	for _, want := range []string{`name="reports" value="fake"`, `name="reports_enabled_fake" value="1" form="sched" aria-label="Read your fake reports" checked`,
		`href="/reports?platform=fake">2 reports`} {
		if !strings.Contains(body, want) {
			t.Errorf("settings lack %q", want)
		}
	}
	form := url.Values{"platform": {"fake"}, "enabled": {"1"}, "quick": {"30m"}, "full": {"1d"}, "reports": {"fake"}}
	if res, _ := e.do(c, "POST", "/settings/platform", form, nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", res.StatusCode)
	}
	if on, _, _ := e.store.ReportSync(context.Background(), "fake"); on {
		t.Error("still on after switching it off")
	}
	form.Set("reports_enabled_fake", "1")
	e.do(c, "POST", "/settings/platform", form, nil)
	if on, _, _ := e.store.ReportSync(context.Background(), "fake"); !on {
		t.Error("still off after switching it on")
	}
	form.Set("reports", "nope")
	if res, _ := e.do(c, "POST", "/settings/platform", form, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("a platform without reports: %d", res.StatusCode)
	}
}

// Reports has what Programs has: built-in views and saved views in the
// rail, a column picker, and the list as CSV (private like the page).
func TestReportsViewsAndCSV(t *testing.T) {
	e := newTestEnv(t)
	e.addReports(t)
	c := e.client()
	_, body := e.do(c, "GET", "/reports", nil, nil)
	for _, want := range []string{`data-views="/reports"`, `href="/reports?status=you"`, `href="/reports?sort=bounty&amp;status=paid"`,
		`data-colpick="reports"`, `table class="fixed flist rlist cards" data-cols="reports"`, `href="/reports.csv" data-csv-cols="reports"`} {
		if !strings.Contains(body, want) {
			t.Errorf("Reports lacks %q", want)
		}
	}
	// A view keeps the platform, and turns off by clicking it again.
	_, body = e.do(c, "GET", "/reports?status=unpaid&platform=fake", nil, nil)
	if !strings.Contains(body, `href="/reports?platform=fake" title="Valid, with nothing paid yet" aria-current="page"`) {
		t.Error("the Awaiting bounty view isn't on, or doesn't turn off to the platform alone")
	}

	res, body := e.do(c, "GET", "/reports.csv?status=paid&cols=report,bounty", nil, nil)
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("csv: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 2 || strings.TrimSpace(lines[0]) != "platform,program,program_handle,report_id,title,url,earned" ||
		!strings.Contains(lines[1], "r1,Stored <b>XSS</b> on example.com") || !strings.Contains(lines[1], "1500 USD") {
		t.Errorf("csv:\n%s", body)
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if res, _ := ro.do(ro.client(), "GET", "/reports.csv", nil, nil); res.StatusCode != http.StatusNotFound {
		t.Errorf("a read-only copy serves the reports CSV: %d", res.StatusCode)
	}
}

// Platforms, states, severities and years take several values at once,
// each option turning itself on or off and keeping the others.
func TestReportsSeveralPlatforms(t *testing.T) {
	e := newTestEnv(t)
	e.addReports(t)
	if _, err := e.store.AddManualReport(context.Background(), store.ReportInput{Platform: "independent", Title: "SQLi in search",
		State: platform.ReportNew, SubmittedAt: e.store.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	c := e.client()
	_, body := e.do(c, "GET", "/reports?platform=independent", nil, nil)
	if !strings.Contains(body, "SQLi in search") || strings.Contains(body, "Open redirect") {
		t.Error("one platform shows the wrong reports")
	}
	if !strings.Contains(body, `href="/reports?platform=fake%2Cindependent"`) && !strings.Contains(body, `href="/reports?platform=independent%2Cfake"`) {
		t.Error("the other platform's option doesn't add it to the chosen one")
	}
	_, body = e.do(c, "GET", "/reports?platform=fake,independent", nil, nil)
	if !strings.Contains(body, "SQLi in search") || !strings.Contains(body, "Open redirect") || strings.Contains(body, "Stored &lt;b&gt;") {
		t.Error("two platforms, open by default, show the wrong reports")
	}
	if !strings.Contains(body, `href="/reports?platform=independent"`) || !strings.Contains(body, `href="/reports?platform=fake"`) {
		t.Error("an option on doesn't turn itself off, keeping the other")
	}
	_, body = e.do(c, "GET", "/reports?status=all&severity=high,unrated", nil, nil)
	if !strings.Contains(body, "Stored &lt;b&gt;") || !strings.Contains(body, "SQLi in search") {
		t.Error("two severities show the wrong reports")
	}
}

// Settings › Reports sets when a report has gone quiet (14 days unless
// changed); the list, its filter and the API follow it.
func TestQuietDaysSetting(t *testing.T) {
	e := newTestEnv(t)
	e.addReports(t) // r2: new, submitted 20 days ago, no word from the program
	c := e.client()
	h := http.Header{"Origin": {e.srv.URL}}
	quiet := func() int {
		_, body := e.do(c, "GET", "/api/v1/reports?status=stale", nil, nil)
		var l apiMyReportListJSON
		if err := json.Unmarshal([]byte(body), &l); err != nil {
			t.Fatal(err)
		}
		return l.Total
	}
	if _, body := e.do(c, "GET", "/reports", nil, nil); !strings.Contains(body, "no word in 14 days") || quiet() != 1 {
		t.Error("not gone quiet after the default 14 days")
	}
	if _, body := e.do(c, "GET", "/settings?tab=reports", nil, nil); !strings.Contains(body, `name="quiet_days" value="14"`) {
		t.Error("Settings › Reports doesn't show the default")
	}
	if res, _ := e.do(c, "POST", "/settings/reports", url.Values{"quiet_days": {"30"}}, h); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", res.StatusCode)
	}
	if _, body := e.do(c, "GET", "/reports", nil, nil); !strings.Contains(body, "no word in 30 days") || quiet() != 0 {
		t.Error("30 days doesn't take")
	}
	for _, bad := range []string{"0", "366", "soon"} {
		if res, _ := e.do(c, "POST", "/settings/reports", url.Values{"quiet_days": {bad}}, h); res.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, res.StatusCode)
		}
	}
	e.do(c, "POST", "/settings/reports", url.Values{"reset": {"1"}}, h)
	if quiet() != 1 {
		t.Error("reset doesn't go back to 14 days")
	}

	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	if _, body := ro.do(ro.client(), "GET", "/settings?tab=reports", nil, nil); strings.Contains(body, "quiet_days") || strings.Contains(body, `tab=reports"`) {
		t.Error("a read-only copy shows Settings › Reports")
	}
}

// A report's timeline shows its payments: a bounty the platform's timeline
// has gets its amount, and a retest is a step of its own, in order.
func TestReportTimelinePayments(t *testing.T) {
	day := func(d, h int) time.Time { return time.Date(2026, 11, d, h, 0, 0, 0, time.UTC) }
	events := []store.MyReportEvent{
		{Kind: platform.EventBounty, To: "2000.00", At: day(5, 5)},
		{Kind: platform.EventState, From: "retesting", To: "resolved", At: day(13, 9)},
	}
	pays := []store.MyPayment{
		{Kind: "bounty", Amount: 2000, Currency: "USD", AwardedAt: day(5, 6)},
		{Kind: "retest", Amount: 150, Currency: "USD", AwardedAt: day(13, 8)},
	}
	var got []string
	for _, e := range reportTimeline(events, pays) {
		got = append(got, e.Label)
	}
	want := []string{"Bounty awarded: $2,000", "Retest paid: $150", "State: retesting → resolved"}
	if !slices.Equal(got, want) {
		t.Errorf("timeline = %q, want %q", got, want)
	}
	// A bounty the timeline doesn't have is added; one it has twice isn't.
	got = got[:0]
	for _, e := range reportTimeline(nil, pays[:1]) {
		got = append(got, e.Label)
	}
	if !slices.Equal(got, []string{"Bounty awarded: $2,000"}) {
		t.Errorf("payment-only timeline = %q", got)
	}
}

func TestReportsTableAlignmentAndEllipsis(t *testing.T) {
	cssBytes, err := fs.ReadFile(staticFS, "static/css/32-reports.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		`.rlist :is(th, td):is(.c-sev, .c-state, .c-bounty, .c-submitted, .c-triaged, .c-closed) { padding-inline: 8px; text-align: center; }`,
		`.rlist th:is(.c-sev, .c-state, .c-bounty, .c-submitted, .c-triaged, .c-closed) a { justify-content: center; }`,
		`.rlist .rtitle-row { display: flex; flex-wrap: nowrap; align-items: center; gap: 6px; min-width: 0; }`,
		`.rlist .rtitle { flex: 0 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }`,
		`@media (max-width: 900px)`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("32-reports.css lacks %q", want)
		}
	}
}

func TestReportDetailThreadAndSecurity(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) {
		d.SyncPlatformReports = func(context.Context, string) error { return nil }
	})
	ctx := context.Background()
	now := e.store.Now()
	longBody := strings.Repeat("Line of reproduction detail.\n", 30)
	_, err := e.store.SaveReports(ctx, "fake", []platform.Report{
		{
			Key: "rich-1", ProgramHandle: "acme", Title: "Auth bypass", URL: "https://example.com/reports/rich-1",
			State: platform.ReportTriaged, RawState: "triaged", Severity: platform.SeverityHigh,
			SubmittedAt:     now.Add(-10 * 24 * time.Hour),
			FirstResponseAt: func() *time.Time { t := now.Add(-9 * 24 * time.Hour); return &t }(),
			TriagedAt:       func() *time.Time { t := now.Add(-8 * 24 * time.Hour); return &t }(),
			Comments:        4, Unread: true, Detailed: true, PaymentsKnown: true, Marker: "m1",
			Payments: []platform.ReportPayment{
				{Kind: "bounty", Amount: 2500, Currency: "USD", AwardedAt: now.Add(-2 * 24 * time.Hour)},
			},
			Events: []platform.ReportEvent{
				{
					At: now.Add(-9 * 24 * time.Hour), Kind: platform.EventState, From: "new", To: "needs-more-info",
					Author: "triager_1", AuthorRole: platform.EventRoleTriage,
					Body: "Can you share a PoC?\n\n> Quote from report",
				},
				{
					At: now.Add(-8 * 24 * time.Hour), Kind: platform.EventCommentYou,
					Author: "hunter", AuthorRole: platform.EventRoleYou,
					Body: "# Repro\n\n```http\nGET /admin HTTP/1.1\n```\n\n| key | val |\n|---|---|\n| a | b |\n\n" +
						"See [safe](https://example.com/poc) and [bad](javascript:alert(1)).\n\n" +
						"<script>alert('xss')</script><img src=x onerror=alert(1)>",
				},
				{
					At: now.Add(-7 * 24 * time.Hour), Kind: platform.EventCommentProgram,
					Author: "sec_bot", AuthorRole: platform.EventRoleBot,
					Body: longBody,
				},
				{
					At: now.Add(-6 * 24 * time.Hour), Kind: platform.EventCommentProgram,
					Author: "legacy_staff", AuthorRole: platform.EventRoleStaff,
					Body: "",
				},
			},
		},
		{
			Key: "empty-synced", ProgramHandle: "acme", Title: "Unsynced details",
			State: platform.ReportNew, SubmittedAt: now.Add(-3 * 24 * time.Hour),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AddManualReport(ctx, store.ReportInput{
		Platform: "independent", Title: "Manual report", State: platform.ReportNew, SubmittedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	rs, err := e.store.MyReports(ctx, store.ReportFilter{})
	if err != nil {
		t.Fatal(err)
	}
	byTitle := map[string]store.MyReport{}
	for _, r := range rs {
		byTitle[r.Title] = r
	}

	c := e.client()
	richID := strconv.FormatInt(byTitle["Auth bypass"].ID, 10)
	res, body := e.do(c, "GET", "/reports/"+richID, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	for _, want := range []string{
		`action="/reports/` + richID + `/sync"`,
		`Sync replies`,
		`class="panel rmilestones"`,
		`class="panel rthread"`,
		`Activity &amp; Replies`,
		`data-thread-filter="all"`,
		`data-thread-filter="replies"`,
		`data-thread-filter="status"`,
		`data-thread-order="asc"`,
		`role-triage`, `@triager_1`, `State: new → needs-more-info`, `<blockquote>`,
		`role-you`, `@hunter`, `<h3>Repro</h3>`, `<pre><code class="language-http">`, `<table>`, `href="https://example.com/poc"`,
		`role-bot`, `@sec_bot`, `data-collapsible`, `Show full reply`,
		`is-legacy`, `role-staff`, `@legacy_staff`, `Reply text not synced yet`,
		`class="rearned-hero"`, `$2.5k`,
		`Program: 3 · You: 1`, `unread`,
		`report-thread.js`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("rich report page missing %q", want)
		}
	}
	for _, bad := range []string{"<script>alert", "<img src=x", `href="javascript:`, "{{.", "{{$"} {
		if strings.Contains(body, bad) {
			t.Errorf("rich report page leaked unsafe or template content %q", bad)
		}
	}

	// Synced empty report shows sync CTA when SyncPlatformReports is wired.
	emptyID := strconv.FormatInt(byTitle["Unsynced details"].ID, 10)
	_, emptyBody := e.do(c, "GET", "/reports/"+emptyID, nil, nil)
	if !strings.Contains(emptyBody, "Not read yet: the next sync reads it.") || !strings.Contains(emptyBody, `action="/reports/`+emptyID+`/sync"`) {
		t.Errorf("empty synced report missing sync prompt or CTA")
	}

	// Manual report shows manual empty state and no sync button.
	manualID := strconv.FormatInt(byTitle["Manual report"].ID, 10)
	_, manualBody := e.do(c, "GET", "/reports/"+manualID, nil, nil)
	if !strings.Contains(manualBody, "Reports added by hand have no timeline.") || strings.Contains(manualBody, "/sync") {
		t.Errorf("manual report page unexpected empty/sync markup")
	}

	// Chinese rendering of the rich report detail page.
	_, zhBody := e.do(c, "GET", "/reports/"+richID, nil, http.Header{"Accept-Language": {"zh-CN"}})
	for _, want := range []string{"动态与回复", "同步回复", "关键节点", `data-thread-filter="replies" aria-pressed="false">回复 <em>`, "<th>回复</th>", "状态与赏金", "最早在前", "展开全文", "回复正文尚未同步", "项目方：3 · 你：1"} {
		if !strings.Contains(zhBody, want) {
			t.Errorf("zh report detail missing %q", want)
		}
	}
	if strings.Contains(zhBody, "{{") || strings.Contains(zhBody, "}}") {
		t.Error("zh report detail leaked raw template braces")
	}

	// Read-only / nil SyncPlatformReports hides Sync replies button.
	eNoSync := newTestEnv(t)
	eNoSync.addReports(t)
	rs2, _ := eNoSync.store.MyReports(ctx, store.ReportFilter{})
	_, noSyncBody := eNoSync.do(eNoSync.client(), "GET", "/reports/"+strconv.FormatInt(rs2[0].ID, 10), nil, nil)
	if strings.Contains(noSyncBody, "/sync") {
		t.Error("sync button rendered when SyncPlatformReports is nil")
	}
}

func TestReportContentSettingsAndWriteupUI(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) {
		d.SyncPlatformReports = func(context.Context, string) error { return nil }
	})
	c := e.client()
	h := http.Header{"Origin": {e.srv.URL}}
	ctx := context.Background()
	now := e.store.Now()

	// Seed a platform report without a write-up yet.
	if _, err := e.store.SaveReports(ctx, "fake", []platform.Report{{
		Key: "wu-1", ProgramHandle: "acme", Title: "Writeup opt-in check",
		State: platform.ReportTriaged, SubmittedAt: now, Marker: "m1", Detailed: true,
	}}); err != nil {
		t.Fatal(err)
	}
	rs, _ := e.store.MyReports(ctx, store.ReportFilter{Platform: "fake"})
	repID := strconv.FormatInt(rs[0].ID, 10)

	// Default Settings › Reports: sync_comments checked, sync_body unchecked.
	_, sbody := e.do(c, "GET", "/settings?tab=reports", nil, nil)
	if !strings.Contains(sbody, `name="sync_comments" value="1" checked`) {
		t.Error("sync_comments should be checked by default")
	}
	if strings.Contains(sbody, `name="sync_body" value="1" checked`) {
		t.Error("sync_body should be unchecked by default")
	}

	// Report page shows opt-in prompt linking to Settings › Reports.
	_, rbody := e.do(c, "GET", "/reports/"+repID, nil, nil)
	if !strings.Contains(rbody, "/settings?tab=reports#report-content") {
		t.Error("report page missing opt-in link when sync_body is disabled")
	}

	// Enable sync_body via Settings › Reports form.
	res, _ := e.do(c, "POST", "/settings/reports/content", url.Values{
		"sync_comments": {"1"},
		"sync_body":     {"1"},
	}, h)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=reports&msg=report-content-saved" {
		t.Fatalf("content settings save = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}
	if on, err := e.store.ReportSyncBody(ctx); err != nil || !on {
		t.Fatalf("ReportSyncBody = %v (%v), want true", on, err)
	}
	if markers, _ := e.store.ReportMarkers(ctx, "fake"); markers["wu-1"] != "" {
		t.Fatalf("marker not cleared after enabling sync_body: %v", markers)
	}

	// With sync_body enabled and not yet synced, report page prompts to Sync now.
	_, rbodyOn := e.do(c, "GET", "/reports/"+repID, nil, nil)
	if !strings.Contains(rbodyOn, "Write-up not synced yet.") || !strings.Contains(rbodyOn, "Sync now") {
		t.Error("report page missing Sync now prompt when sync_body is enabled")
	}

	// Save synced write-up (including XSS attempt and long lines) and verify rendering.
	longBody := "## Summary\n" + strings.Repeat("Exploit detail paragraph.\n", 35) + "<script>alert(1)</script>"
	if _, err := e.store.SaveReports(ctx, "fake", []platform.Report{{
		Key: "wu-1", ProgramHandle: "acme", Title: "Writeup opt-in check",
		State: platform.ReportTriaged, SubmittedAt: now, Marker: "m2", Detailed: true,
		Body: longBody, PoC: "curl https://example.com/poc", Impact: "Admin takeover", BodySynced: true,
	}}); err != nil {
		t.Fatal(err)
	}
	_, richBody := e.do(c, "GET", "/reports/"+repID, nil, nil)
	for _, want := range []string{
		`class="panel rwriteup"`,
		`data-rwriteup`,
		"Description",
		"Proof of concept",
		"Impact",
		"Show full write-up",
		"curl https://example.com/poc",
		"Admin takeover",
	} {
		if !strings.Contains(richBody, want) {
			t.Errorf("report page with write-up missing %q", want)
		}
	}
	if strings.Contains(richBody, "<script>alert") {
		t.Error("report write-up leaked raw script tag")
	}

	_, zhRich := e.do(c, "GET", "/reports/"+repID, nil, http.Header{"Accept-Language": {"zh-CN"}})
	for _, want := range []string{"报告正文", "漏洞描述", "复现步骤 / PoC", "危害影响", "展开全文"} {
		if !strings.Contains(zhRich, want) {
			t.Errorf("zh report write-up missing %q", want)
		}
	}

	// Clear stored write-ups wipes the body, poc and impact.
	res, _ = e.do(c, "POST", "/settings/reports/clear-bodies", url.Values{}, h)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/settings?tab=reports&msg=report-bodies-cleared" {
		t.Fatalf("clear-bodies = %d -> %q", res.StatusCode, res.Header.Get("Location"))
	}
	gotRep, _ := e.store.MyReportByID(ctx, rs[0].ID)
	if gotRep.Body != "" || gotRep.PoC != "" || gotRep.Impact != "" || gotRep.BodySyncedAt != nil {
		t.Fatalf("clear-bodies did not wipe stored write-up: %+v", gotRep)
	}

	// ReadOnly blocks both settings endpoints with 403.
	ro := newTestEnv(t, func(d *Deps) { d.ReadOnly = true })
	for _, path := range []string{"/settings/reports/content", "/settings/reports/clear-bodies"} {
		if rres, _ := ro.do(ro.client(), "POST", path, url.Values{}, http.Header{"Origin": {ro.srv.URL}}); rres.StatusCode != http.StatusForbidden {
			t.Errorf("ReadOnly POST %s = %d, want 403", path, rres.StatusCode)
		}
	}
}

func TestReportDetailSyncedEmptyStates(t *testing.T) {
	e := newTestEnv(t, func(d *Deps) {
		d.SyncPlatformReports = func(context.Context, string) error { return nil }
	})
	ctx := context.Background()
	now := e.store.Now()
	if err := e.store.SetReportSyncBody(ctx, true); err != nil {
		t.Fatal(err)
	}

	if _, err := e.store.SaveReports(ctx, "fake", []platform.Report{
		{
			Key: "synced-empty", ProgramHandle: "acme", Title: "Synced empty report",
			State: platform.ReportNew, SubmittedAt: now.Add(-2 * time.Hour),
			Marker: "m1", Detailed: true, BodySynced: true,
		},
		{
			Key: "unsynced-empty", ProgramHandle: "acme", Title: "Unsynced empty report",
			State: platform.ReportNew, SubmittedAt: now.Add(-time.Hour),
			Detailed: false, BodySynced: false,
		},
	}); err != nil {
		t.Fatal(err)
	}

	rs, err := e.store.MyReports(ctx, store.ReportFilter{Platform: "fake"})
	if err != nil || len(rs) != 2 {
		t.Fatalf("MyReports: %+v %v", rs, err)
	}
	byKey := map[string]store.MyReport{}
	for _, r := range rs {
		byKey[r.Key] = r
	}

	c := e.client()
	syncedID := strconv.FormatInt(byKey["synced-empty"].ID, 10)
	res, syncedBody := e.do(c, "GET", "/reports/"+syncedID, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("synced-empty status = %d", res.StatusCode)
	}
	for _, want := range []string{
		"No replies in this report yet.",
		`action="/reports/` + syncedID + `/sync"`,
		"Sync replies",
		"Report content",
		"Synced ",
		"· —",
		"Sync now",
	} {
		if !strings.Contains(syncedBody, want) {
			t.Errorf("synced-empty page missing %q", want)
		}
	}
	for _, bad := range []string{"Not read yet: the next sync reads it.", "Write-up not synced yet."} {
		if strings.Contains(syncedBody, bad) {
			t.Errorf("synced-empty page unexpectedly showed %q", bad)
		}
	}

	unsyncedID := strconv.FormatInt(byKey["unsynced-empty"].ID, 10)
	_, unsyncedBody := e.do(c, "GET", "/reports/"+unsyncedID, nil, nil)
	for _, want := range []string{"Not read yet: the next sync reads it.", "Write-up not synced yet."} {
		if !strings.Contains(unsyncedBody, want) {
			t.Errorf("unsynced-empty page missing %q", want)
		}
	}
}

func TestReportUntriagedSubmittedSeverity(t *testing.T) {
	e := newTestEnv(t)
	ctx := context.Background()
	now := e.store.Now()
	if _, err := e.store.SaveReports(ctx, "fake", []platform.Report{
		{
			Key: "untriaged-new", ProgramHandle: "acme", Title: "Untriaged new report",
			State: platform.ReportNew, Severity: "", SubmittedSeverity: platform.SeverityMedium, SeverityChanged: false,
			SubmittedAt: now.Add(-3 * time.Hour),
		},
		{
			Key: "triage-cleared", ProgramHandle: "acme", Title: "Triage cleared report",
			State: platform.ReportNew, Severity: "", SeverityLabel: "Undecided", SubmittedSeverity: platform.SeverityHigh, SeverityChanged: true,
			SubmittedAt: now.Add(-2 * time.Hour),
		},
		{
			Key: "closed-na", ProgramHandle: "acme", Title: "Closed NA report",
			State: platform.ReportNotApplicable, Severity: "", SubmittedSeverity: platform.SeverityHigh, SeverityChanged: false,
			SubmittedAt: now.Add(-1 * time.Hour),
		},
	}); err != nil {
		t.Fatal(err)
	}

	rs, err := e.store.MyReports(ctx, store.ReportFilter{Platform: "fake"})
	if err != nil || len(rs) != 3 {
		t.Fatalf("MyReports: %+v %v", rs, err)
	}
	byKey := map[string]store.MyReport{}
	for _, r := range rs {
		byKey[r.Key] = r
	}

	c := e.client()

	// Check /reports?status=all and /reports/{id} for each report.
	res, allBody := e.do(c, "GET", "/reports?status=all", nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("/reports?status=all status = %d", res.StatusCode)
	}
	if !strings.Contains(allBody, `<span class="sev medium" title="Submitted as medium">medium</span>`) {
		t.Errorf("/reports?status=all missing submitted medium badge for untriaged report")
	}
	if strings.Contains(allBody, "sev medium was") {
		t.Errorf("/reports?status=all unexpectedly rendered sev medium was")
	}
	if !strings.Contains(allBody, `class="sev high was"`) || !strings.Contains(allBody, "changed to") {
		t.Errorf("/reports?status=all missing triage-cleared high->unrated transition")
	}

	// (a) Undecided new report with SubmittedSeverity=medium.
	untriagedID := strconv.FormatInt(byKey["untriaged-new"].ID, 10)
	res, bodyA := e.do(c, "GET", "/reports/"+untriagedID, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("untriaged detail status = %d", res.StatusCode)
	}
	if !strings.Contains(bodyA, `<span class="sev medium" title="Submitted as medium">medium</span>`) {
		t.Errorf("untriaged detail missing medium badge: %s", bodyA)
	}
	if strings.Contains(bodyA, "sev medium was") || strings.Contains(bodyA, "changed to") {
		t.Errorf("untriaged detail unexpectedly showed transition")
	}

	// (b) Triage-cleared new report with SubmittedSeverity=high, SeverityChanged=true.
	clearedID := strconv.FormatInt(byKey["triage-cleared"].ID, 10)
	res, bodyB := e.do(c, "GET", "/reports/"+clearedID, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("triage-cleared detail status = %d", res.StatusCode)
	}
	for _, want := range []string{`class="sev high was"`, "changed to", `<span class="zero" title="Undecided">—</span>`} {
		if !strings.Contains(bodyB, want) {
			t.Errorf("triage-cleared detail missing %q", want)
		}
	}

	// (c) Closed unrated not_applicable report with SubmittedSeverity=high, SeverityChanged=false.
	closedID := strconv.FormatInt(byKey["closed-na"].ID, 10)
	res, bodyC := e.do(c, "GET", "/reports/"+closedID, nil, nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("closed-na detail status = %d", res.StatusCode)
	}
	if !strings.Contains(bodyC, `<span class="zero" title="Not rated · Submitted as high">—</span>`) {
		t.Errorf("closed-na detail missing zero badge with Submitted as high title")
	}
	if strings.Contains(bodyC, "sev high was") || strings.Contains(bodyC, "changed to") {
		t.Errorf("closed-na detail unexpectedly showed transition")
	}

	// Filter checks: /reports?severity=medium matches (a) only; /reports?severity=unrated matches (b) (and (c) under status=all), not (a).
	_, medBody := e.do(c, "GET", "/reports?severity=medium", nil, nil)
	if !strings.Contains(medBody, "Untriaged new report") || strings.Contains(medBody, "Triage cleared report") || strings.Contains(medBody, "Closed NA report") {
		t.Errorf("/reports?severity=medium matched wrong reports")
	}
	_, unratedOpenBody := e.do(c, "GET", "/reports?severity=unrated", nil, nil)
	if strings.Contains(unratedOpenBody, "Untriaged new report") || !strings.Contains(unratedOpenBody, "Triage cleared report") {
		t.Errorf("/reports?severity=unrated matched wrong reports")
	}
	_, unratedBody := e.do(c, "GET", "/reports?status=all&severity=unrated", nil, nil)
	if strings.Contains(unratedBody, "Untriaged new report") || !strings.Contains(unratedBody, "Triage cleared report") || !strings.Contains(unratedBody, "Closed NA report") {
		t.Errorf("/reports?status=all&severity=unrated matched wrong reports")
	}
}
