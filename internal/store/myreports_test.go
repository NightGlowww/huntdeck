package store

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mdpsec/huntdeck/internal/db"
	"github.com/mdpsec/huntdeck/internal/platform"
)

func reportAt(day int) time.Time { return time.Date(2026, 3, day, 10, 0, 0, 0, time.UTC) }

// A sync stores reports, keeps what the user set by hand, reads details
// only when they were read whole, and reports what changed: a new report
// alone, then state, severity, bounties and the program waiting.
func TestSaveReports(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)
	exec(t, st, `INSERT INTO programs (id, platform, handle, name, url, private, state, offers_bounty, raw, first_seen_at, last_seen_at)
		VALUES (7, 'bugcrowd', 'Acme-BB', 'Acme', 'https://example.com/acme', 1, 'open', 1, '{}', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z')`)
	first := platform.Report{Key: "r1", ProgramHandle: "acme-bb", ProgramName: "Acme", Title: "XSS on example.com", URL: "https://example.com/r1",
		State: platform.ReportNew, RawState: "nue", SubmittedAt: reportAt(1), Marker: "m1", Comments: 1}
	ch, err := st.SaveReports(ctx, "bugcrowd", []platform.Report{first})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 1 || ch[0].Kind != ReportChangeNew {
		t.Fatalf("first save: %+v, want one new", ch)
	}
	if m, _ := st.ReportMarkers(ctx, "bugcrowd"); len(m) != 0 {
		t.Errorf("markers before details were read: %v", m)
	}
	rs, err := st.MyReports(ctx, ReportFilter{})
	if err != nil || len(rs) != 1 {
		t.Fatalf("reports: %v %v", rs, err)
	}
	r := rs[0]
	if r.ProgramID == nil || *r.ProgramID != 7 || r.ProgramHandle != "Acme-BB" || !r.ProgramPrivate {
		t.Errorf("program not matched by handle regardless of case: %+v", r)
	}

	// The user corrects the title; the details are read with a bounty that
	// was there all along and the severity triage gave it (not news: the
	// first details are the report's past).
	if err := st.UpdateReport(ctx, r.ID, ReportInput{Title: "My title", Set: []string{"title"}}); err != nil {
		t.Fatal(err)
	}
	second := first
	second.State, second.RawState, second.Severity, second.SubmittedSeverity, second.SeverityChanged = platform.ReportAccepted, "unresolved", platform.SeverityHigh, platform.SeverityMedium, true
	second.Detailed, second.PaymentsKnown, second.Marker = true, true, "m2"
	second.Payments = []platform.ReportPayment{{Kind: "bounty", Amount: 500, Currency: "usd", AwardedAt: reportAt(5)}}
	second.Events = []platform.ReportEvent{{At: reportAt(2), Kind: platform.EventState, From: "nue", To: "triaged"}}
	if ch, err = st.SaveReports(ctx, "bugcrowd", []platform.Report{second}); err != nil {
		t.Fatal(err)
	}
	if kinds := changeKinds(ch); kinds != "state" {
		t.Errorf("second save changes %q, want state (the bounty and severity were read for the first time)", kinds)
	}
	r, _ = st.MyReportByID(ctx, r.ID)
	if r.Title != "My title" || r.State != platform.ReportAccepted || r.SubmittedSeverity != platform.SeverityMedium || !r.SeverityChanged {
		t.Errorf("after details: %+v", r)
	}
	if len(r.Payments) != 1 || r.Payments[0].Currency != "USD" || r.Payments[0].Amount != 500 {
		t.Errorf("payments: %+v", r.Payments)
	}
	if ev, _ := st.MyReportEvents(ctx, r.ID); len(ev) != 1 {
		t.Errorf("events: %+v", ev)
	}
	if m, _ := st.ReportMarkers(ctx, "bugcrowd"); m["r1"] != "m2" {
		t.Errorf("marker %v, want m2", m)
	}

	// A listing-only save keeps what only details give; a new bonus and
	// the program asking for something are news.
	third := first
	third.State, third.Severity, third.Marker, third.Comments = platform.ReportAccepted, platform.SeverityHigh, "m3", 0
	if ch, err = st.SaveReports(ctx, "bugcrowd", []platform.Report{third}); err != nil {
		t.Fatal(err)
	}
	if len(ch) != 0 {
		t.Errorf("listing-only save changes %+v, want none", ch)
	}
	r, _ = st.MyReportByID(ctx, r.ID)
	if r.SubmittedSeverity != platform.SeverityMedium || !r.SeverityChanged || r.Comments != 1 || len(r.Payments) != 1 {
		t.Errorf("listing-only save lost detail fields: %+v", r)
	}
	if m, _ := st.ReportMarkers(ctx, "bugcrowd"); m["r1"] != "m2" {
		t.Errorf("marker moved without details: %v", m)
	}
	fourth := second
	fourth.Marker, fourth.WaitingOn = "m4", "you"
	fourth.Payments = append(fourth.Payments, platform.ReportPayment{Kind: "bonus", Amount: 50, Currency: "USD", AwardedAt: reportAt(9)})
	if ch, err = st.SaveReports(ctx, "bugcrowd", []platform.Report{fourth}); err != nil {
		t.Fatal(err)
	}
	if kinds := changeKinds(ch); kinds != "bounty,waiting" {
		t.Errorf("fourth save changes %q, want bounty,waiting", kinds)
	}

	// A complete listing without it marks it gone; seen again, it's back.
	if n, err := st.MarkReportsGone(ctx, "bugcrowd", []string{"other"}); err != nil || n != 1 {
		t.Errorf("gone: %d %v", n, err)
	}
	if n, _ := st.MarkReportsGone(ctx, "bugcrowd", nil); n != 0 {
		t.Errorf("an empty listing marked %d gone", n)
	}
	if _, err := st.SaveReports(ctx, "bugcrowd", []platform.Report{third}); err != nil {
		t.Fatal(err)
	}
	if r, _ = st.MyReportByID(ctx, r.ID); r.GoneAt != nil {
		t.Errorf("seen again but still gone")
	}
}

func changeKinds(ch []ReportChange) string {
	var s string
	for i, c := range ch {
		if i > 0 {
			s += ","
		}
		s += c.Kind
	}
	return s
}

// Reports added by hand: stored with their payments, edited, deleted;
// synced ones can't be deleted.
func TestManualReports(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)
	id, err := st.AddManualReport(ctx, ReportInput{Platform: "independent", ProgramName: "Example Corp", Title: "IDOR", State: platform.ReportResolved,
		Severity: platform.SeverityHigh, SubmittedAt: reportAt(3), Payments: []MyPayment{{Kind: "retest", Amount: 100, Currency: "eur", AwardedAt: reportAt(10)},
			{Kind: "bounty", Amount: 1000, Currency: "eur", AwardedAt: reportAt(20)}}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := st.MyReportByID(ctx, id)
	if err != nil || r.Source != ReportByHand || r.ProgramName != "Example Corp" || len(r.Payments) != 2 || r.Payments[1].Currency != "EUR" {
		t.Fatalf("manual report: %+v %v", r, err)
	}
	// Its first bounty is the first bounty paid (not the retest before it).
	if r.FirstBountyAt == nil || !r.FirstBountyAt.Equal(reportAt(20)) {
		t.Errorf("first bounty of a report added by hand = %v, want %v", r.FirstBountyAt, reportAt(20))
	}
	if err := st.UpdateReport(ctx, id, ReportInput{State: platform.ReportDuplicate, Set: []string{"state", "payments"}}); err != nil {
		t.Fatal(err)
	}
	if r, _ = st.MyReportByID(ctx, id); r.State != platform.ReportDuplicate || len(r.Payments) != 0 || len(r.Edits) != 0 {
		t.Errorf("after edit: %+v", r)
	}
	if err := st.DeleteManualReport(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MyReportByID(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted report: %v", err)
	}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{{Key: "9", State: platform.ReportNew, SubmittedAt: reportAt(1)}}); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.MyReports(ctx, ReportFilter{Platform: "hackerone"})
	if err := st.DeleteManualReport(ctx, rs[0].ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting a synced report: %v", err)
	}
}

// Payments added by hand to a synced report (a make-it-right payment) stay
// through syncs, which replace only the platform's; an edit replaces only
// the hand-added ones.
func TestHandPaymentsOnSyncedReport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	synced := platform.Report{Key: "r9", ProgramName: "Acme", Title: "IDOR", State: platform.ReportNotApplicable, SubmittedAt: reportAt(1),
		Detailed: true, PaymentsKnown: true, Marker: "m1",
		Payments: []platform.ReportPayment{{Ref: "p1", Kind: "bounty", Amount: 300, Currency: "USD", AwardedAt: reportAt(4)}}}
	if _, err := st.SaveReports(ctx, "bugcrowd", []platform.Report{synced}); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.MyReports(ctx, ReportFilter{Platform: "bugcrowd"})
	id := rs[0].ID
	if err := st.UpdateReport(ctx, id, ReportInput{Set: []string{"payments"}, Payments: []MyPayment{
		{Kind: "other", Amount: 4500, Currency: "usd", AwardedAt: reportAt(20)}, {Kind: "bonus", Amount: 100, Currency: "EUR", AwardedAt: reportAt(21)}}}); err != nil {
		t.Fatal(err)
	}
	pays := func() (platformTotal, handTotal float64, hand int) {
		t.Helper()
		r, err := st.MyReportByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range r.Payments {
			if p.ByHand() {
				handTotal += p.Amount
				hand++
			} else {
				platformTotal += p.Amount
			}
		}
		return
	}
	if pt, ht, n := pays(); pt != 300 || ht != 4600 || n != 2 {
		t.Fatalf("after adding: platform %v, by hand %v (%d), want 300 and 4600 (2)", pt, ht, n)
	}
	// The platform's payments change; the hand-added ones stay.
	synced.Marker, synced.Payments = "m2", []platform.ReportPayment{{Ref: "p1", Kind: "bounty", Amount: 300, Currency: "USD", AwardedAt: reportAt(4)},
		{Ref: "p2", Kind: "bonus", Amount: 50, Currency: "USD", AwardedAt: reportAt(25)}}
	ch, err := st.SaveReports(ctx, "bugcrowd", []platform.Report{synced})
	if err != nil {
		t.Fatal(err)
	}
	if pt, ht, n := pays(); pt != 350 || ht != 4600 || n != 2 {
		t.Errorf("after a sync: platform %v, by hand %v (%d), want 350 and 4600 (2)", pt, ht, n)
	}
	if kinds := changeKinds(ch); kinds != "bounty" {
		t.Errorf("sync changes %q, want only the platform's new bonus", kinds)
	}
	// An edit replaces only the hand-added payments; none clears them.
	if err := st.UpdateReport(ctx, id, ReportInput{Set: []string{"payments"}}); err != nil {
		t.Fatal(err)
	}
	if pt, ht, n := pays(); pt != 350 || ht != 0 || n != 0 {
		t.Errorf("after clearing: platform %v, by hand %v (%d), want 350 and none", pt, ht, n)
	}
}

// Every editable field has its update.
func TestReportFieldUpdates(t *testing.T) {
	for _, f := range EditableReportFields {
		if reportFieldUpdates[f] == "" {
			t.Errorf("no update for %s", f)
		}
	}
	if len(reportFieldUpdates) != len(EditableReportFields) {
		t.Errorf("%d updates for %d fields", len(reportFieldUpdates), len(EditableReportFields))
	}
}

// News on reports is kept for the notifier once the platform's reports
// have been listed before, never for a muted report, and let go once
// queued.
func TestReportNotices(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)
	r1 := platform.Report{Key: "r1", ProgramName: "Acme", Title: "XSS", State: platform.ReportNew, SubmittedAt: reportAt(1)}
	r2 := platform.Report{Key: "r2", ProgramName: "Acme", Title: "IDOR", State: platform.ReportNew, SubmittedAt: reportAt(2)}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{r1, r2}); err != nil {
		t.Fatal(err)
	}
	if ns, err := st.ReportNotices(ctx); err != nil || len(ns) != 0 {
		t.Fatalf("the first listing made notices: %+v %v", ns, err)
	}
	if err := st.SetReportsSynced(ctx, "hackerone"); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.MyReports(ctx, ReportFilter{})
	for _, r := range rs {
		if r.Key == "r2" {
			if err := st.MuteReport(ctx, r.ID, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	r1.State, r2.State = platform.ReportTriaged, platform.ReportTriaged
	r3 := platform.Report{Key: "r3", ProgramName: "Acme", Title: "SSRF", State: platform.ReportNew, SubmittedAt: reportAt(3)}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{r1, r2, r3}); err != nil {
		t.Fatal(err)
	}
	ns, err := st.ReportNotices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ns) != 2 || ns[0].Kind != ReportChangeState || ns[0].From != "new" || ns[0].To != "triaged" || ns[0].Report.Title != "XSS" ||
		ns[1].Kind != ReportChangeNew || ns[1].Report.Title != "SSRF" {
		t.Fatalf("notices: %+v", ns)
	}
	if err := st.QueueReportNotices(ctx, []int64{ns[0].ID, ns[1].ID}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if ns, _ := st.ReportNotices(ctx); len(ns) != 0 {
		t.Errorf("queued notices still waiting: %+v", ns)
	}
}

func TestReportEventMetadataAndTrim(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)

	longBody := strings.Repeat("€", platform.MaxEventBodyBytes/3+10)
	trimmed := platform.TrimEventBody("\r\n  " + longBody + "\r\n  ")
	if len(trimmed) > platform.MaxEventBodyBytes || !utf8.ValidString(trimmed) || !strings.HasSuffix(trimmed, "…") {
		t.Fatalf("TrimEventBody long: len=%d valid=%v suffix=%v", len(trimmed), utf8.ValidString(trimmed), strings.HasSuffix(trimmed, "…"))
	}
	if got := platform.TrimEventBody("  hello\r\nworld\rline  "); got != "hello\nworld\nline" {
		t.Fatalf("TrimEventBody newlines = %q", got)
	}

	r := platform.Report{
		Key:         "r1",
		ProgramName: "Acme",
		Title:       "XSS",
		State:       platform.ReportTriaged,
		SubmittedAt: reportAt(1),
		Detailed:    true,
		Marker:      "m1",
		Events: []platform.ReportEvent{
			{
				At:         reportAt(2),
				Kind:       platform.EventCommentProgram,
				Author:     "triager_bob",
				AuthorRole: platform.EventRoleTriage,
				Body:       platform.TrimEventBody("  Thanks for the report!\r\nWe reproduced it.  "),
				ExternalID: "evt-101",
			},
			{
				At:         reportAt(3),
				Kind:       platform.EventCommentYou,
				Author:     "hunter_alice",
				AuthorRole: platform.EventRoleYou,
				Body:       trimmed,
				ExternalID: "evt-102",
			},
		},
	}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	rs, err := st.MyReports(ctx, ReportFilter{})
	if err != nil || len(rs) != 1 {
		t.Fatalf("MyReports: %v %v", rs, err)
	}
	got, err := st.MyReportEvents(ctx, rs[0].ID)
	if err != nil || len(got) != 2 {
		t.Fatalf("MyReportEvents: %+v %v", got, err)
	}
	if got[0].Author != "triager_bob" || got[0].AuthorRole != platform.EventRoleTriage ||
		got[0].Body != "Thanks for the report!\nWe reproduced it." || got[0].ExternalID != "evt-101" {
		t.Errorf("event[0] = %+v", got[0])
	}
	if got[1].Author != "hunter_alice" || got[1].AuthorRole != platform.EventRoleYou ||
		got[1].Body != trimmed || got[1].ExternalID != "evt-102" {
		t.Errorf("event[1] mismatch: author=%q role=%q ext=%q len=%d", got[1].Author, got[1].AuthorRole, got[1].ExternalID, len(got[1].Body))
	}
}

func TestClearReportMarker(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)

	r := platform.Report{
		Key:         "r1",
		ProgramName: "Acme",
		Title:       "Original Title",
		State:       platform.ReportTriaged,
		SubmittedAt: reportAt(1),
		Detailed:    true,
		Marker:      "m1",
	}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	rs, err := st.MyReports(ctx, ReportFilter{})
	if err != nil || len(rs) != 1 {
		t.Fatalf("MyReports: %v %v", rs, err)
	}
	id := rs[0].ID
	if err := st.UpdateReport(ctx, id, ReportInput{Title: "Edited Title", Set: []string{"title"}}); err != nil {
		t.Fatal(err)
	}

	if err := st.ClearReportMarker(ctx, id); err != nil {
		t.Fatalf("ClearReportMarker: %v", err)
	}
	// Calling again when marker is already empty still succeeds for an existing platform report.
	if err := st.ClearReportMarker(ctx, id); err != nil {
		t.Fatalf("ClearReportMarker idempotent: %v", err)
	}

	markers, err := st.ReportMarkers(ctx, "hackerone")
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := markers["r1"]; !ok || m != "" {
		t.Errorf("markers[r1] = (%q, %v), want (\"\", true) so detail_at stayed non-NULL", m, ok)
	}
	got, err := st.MyReportByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "Edited Title" || !got.Edits["title"] {
		t.Errorf("manual edit lost: %+v", got)
	}

	manualID, err := st.AddManualReport(ctx, ReportInput{
		Platform:    "independent",
		ProgramName: "Manual Corp",
		Title:       "SSRF",
		State:       platform.ReportNew,
		SubmittedAt: reportAt(2),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ClearReportMarker(ctx, manualID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ClearReportMarker(manual) = %v, want ErrNotFound", err)
	}
	if err := st.ClearReportMarker(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("ClearReportMarker(missing) = %v, want ErrNotFound", err)
	}
}

func TestMigration0091BackfillsWithoutDuplicateNotices(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	var pre91 []db.Migration
	for _, m := range migrations {
		if m.Version < 91 {
			pre91 = append(pre91, m)
		}
	}
	if len(pre91) == len(migrations) {
		t.Fatal("expected migration 0091 to exist")
	}
	if _, err := d.Migrate(ctx, pre91, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}

	const ts0 = "2026-03-01T10:00:00.000Z"
	if _, err := d.W.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('reports.hackerone.synced_at', ?, ?)`, ts0, ts0); err != nil {
		t.Fatal(err)
	}
	var reportID int64
	err = d.W.QueryRowContext(ctx, `INSERT INTO my_reports (
		platform, report_key, program_name, title, state, severity, waiting_on, submitted_at, source, marker, detail_at, payments_at, first_seen_at, updated_at
	) VALUES ('hackerone', 'r1', 'Acme', 'XSS', 'triaged', 'high', 'you', ?, 'platform', 'old-marker', ?, ?, ?, ?) RETURNING id`,
		ts0, ts0, ts0, ts0, ts0).Scan(&reportID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO my_report_events (report_id, at, kind, from_value, to_value) VALUES (?, ?, 'comment_program', '', '')`, reportID, ts0); err != nil {
		t.Fatal(err)
	}
	if _, err := d.W.ExecContext(ctx, `INSERT INTO my_report_payments (report_id, ref, kind, amount, currency, awarded_at) VALUES (?, 'p1', 'bounty', 500, 'USD', ?)`, reportID, ts0); err != nil {
		t.Fatal(err)
	}

	n, err := d.Migrate(ctx, migrations, t.TempDir(), slog.New(slog.DiscardHandler))
	if err != nil || n == 0 {
		t.Fatalf("Migrate to latest: n=%d err=%v", n, err)
	}

	var marker string
	var detailAt *string
	if err := d.R.QueryRowContext(ctx, `SELECT marker, detail_at FROM my_reports WHERE id = ?`, reportID).Scan(&marker, &detailAt); err != nil {
		t.Fatal(err)
	}
	if marker != "" {
		t.Errorf("marker after migration = %q, want empty", marker)
	}
	if detailAt == nil {
		t.Fatal("detail_at became NULL after migration; would cause duplicate notifications")
	}

	st := New(d, nil)
	markers, err := st.ReportMarkers(ctx, "hackerone")
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := markers["r1"]; !ok || m != "" {
		t.Fatalf("ReportMarkers = %v, want r1:\"\"", markers)
	}

	// Re-syncing the unchanged report backfills body/author/role/external_id with zero notices.
	ch, err := st.SaveReports(ctx, "hackerone", []platform.Report{{
		Key:           "r1",
		ProgramName:   "Acme",
		Title:         "XSS",
		State:         platform.ReportTriaged,
		Severity:      platform.SeverityHigh,
		WaitingOn:     "you",
		SubmittedAt:   reportAt(1),
		Marker:        "old-marker",
		Detailed:      true,
		PaymentsKnown: true,
		Payments:      []platform.ReportPayment{{Ref: "p1", Kind: "bounty", Amount: 500, Currency: "USD", AwardedAt: reportAt(1)}},
		Events: []platform.ReportEvent{{
			At:         reportAt(1),
			Kind:       platform.EventCommentProgram,
			Author:     "triage_user",
			AuthorRole: platform.EventRoleTriage,
			Body:       "Backfilled comment body",
			ExternalID: "c1",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 0 {
		t.Errorf("re-sync emitted changes: %+v", ch)
	}
	if ns, err := st.ReportNotices(ctx); err != nil || len(ns) != 0 {
		t.Errorf("re-sync emitted notices: %+v %v", ns, err)
	}
	evs, err := st.MyReportEvents(ctx, reportID)
	if err != nil || len(evs) != 1 {
		t.Fatalf("MyReportEvents: %+v %v", evs, err)
	}
	if evs[0].Author != "triage_user" || evs[0].AuthorRole != platform.EventRoleTriage || evs[0].Body != "Backfilled comment body" || evs[0].ExternalID != "c1" {
		t.Errorf("backfilled event = %+v", evs[0])
	}
}

func TestReportSyncBodySettingsAndClearBodies(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)

	if bodyOn, err := st.ReportSyncBody(ctx); err != nil || bodyOn {
		t.Fatalf("default ReportSyncBody = %v (%v), want false", bodyOn, err)
	}
	if commentsOn, err := st.ReportSyncComments(ctx); err != nil || !commentsOn {
		t.Fatalf("default ReportSyncComments = %v (%v), want true", commentsOn, err)
	}

	if _, err := st.SaveReports(ctx, "fake", []platform.Report{{
		Key: "r-body", ProgramHandle: "acme", Title: "IDOR", State: platform.ReportTriaged,
		Severity: platform.SeverityHigh, SubmittedAt: reportAt(1), Marker: "m-initial", Detailed: true,
	}}); err != nil {
		t.Fatal(err)
	}
	// Reset notices from initial sync so we verify backfill emits none.
	_, _ = st.SaveReports(ctx, "fake", []platform.Report{{
		Key: "r-body", ProgramHandle: "acme", Title: "IDOR", State: platform.ReportTriaged,
		Severity: platform.SeverityHigh, SubmittedAt: reportAt(1), Marker: "m-initial", Detailed: true,
	}})

	if err := st.SetReportSyncBody(ctx, true); err != nil {
		t.Fatal(err)
	}
	if bodyOn, err := st.ReportSyncBody(ctx); err != nil || !bodyOn {
		t.Fatalf("ReportSyncBody after enable = %v (%v), want true", bodyOn, err)
	}
	markers, err := st.ReportMarkers(ctx, "fake")
	if err != nil || markers["r-body"] != "" {
		t.Fatalf("marker not cleared on SetReportSyncBody(true): %v (%v)", markers, err)
	}

	ch, err := st.SaveReports(ctx, "fake", []platform.Report{{
		Key: "r-body", ProgramHandle: "acme", Title: "IDOR", State: platform.ReportTriaged,
		Severity: platform.SeverityHigh, SubmittedAt: reportAt(1), Marker: "m-with-body", Detailed: true,
		Body: "Description text", PoC: "curl https://example.com", Impact: "Account takeover", BodySynced: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 0 {
		t.Errorf("backfilling body emitted unexpected changes: %+v", ch)
	}
	rs, err := st.MyReports(ctx, ReportFilter{Platform: "fake"})
	if err != nil || len(rs) != 1 {
		t.Fatalf("MyReports: %+v %v", rs, err)
	}
	if rs[0].Body != "Description text" || rs[0].PoC != "curl https://example.com" || rs[0].Impact != "Account takeover" || rs[0].BodySyncedAt == nil {
		t.Fatalf("stored write-up mismatch: %+v", rs[0])
	}

	// Listing-only update (BodySynced=false) preserves existing stored write-up.
	if _, err := st.SaveReports(ctx, "fake", []platform.Report{{
		Key: "r-body", ProgramHandle: "acme", Title: "IDOR", State: platform.ReportTriaged,
		Severity: platform.SeverityHigh, SubmittedAt: reportAt(1), Marker: "m-list", Detailed: false,
	}}); err != nil {
		t.Fatal(err)
	}
	got, err := st.MyReportByID(ctx, rs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Body != "Description text" || got.PoC != "curl https://example.com" || got.Impact != "Account takeover" || got.BodySyncedAt == nil {
		t.Fatalf("listing-only sync wiped stored write-up: %+v", got)
	}

	n, err := st.ClearStoredReportBodies(ctx)
	if err != nil || n != 1 {
		t.Fatalf("ClearStoredReportBodies = %d (%v), want 1", n, err)
	}
	got, err = st.MyReportByID(ctx, rs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Body != "" || got.PoC != "" || got.Impact != "" || got.BodySyncedAt != nil {
		t.Fatalf("ClearStoredReportBodies left data behind: %+v", got)
	}
}

func TestMyReportDetailAt(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)

	if _, err := st.SaveReports(ctx, "fake", []platform.Report{{
		Key: "r-det", ProgramHandle: "acme", Title: "DetailAt check",
		State: platform.ReportNew, SubmittedAt: reportAt(1), Detailed: false,
	}}); err != nil {
		t.Fatal(err)
	}
	rs, err := st.MyReports(ctx, ReportFilter{Platform: "fake"})
	if err != nil || len(rs) != 1 {
		t.Fatalf("MyReports: %+v %v", rs, err)
	}
	if rs[0].DetailAt != nil {
		t.Fatalf("expected DetailAt nil before details synced, got %v", rs[0].DetailAt)
	}

	if _, err := st.SaveReports(ctx, "fake", []platform.Report{{
		Key: "r-det", ProgramHandle: "acme", Title: "DetailAt check",
		State: platform.ReportNew, SubmittedAt: reportAt(1), Marker: "m1", Detailed: true,
	}}); err != nil {
		t.Fatal(err)
	}
	got, err := st.MyReportByID(ctx, rs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DetailAt == nil {
		t.Fatal("expected DetailAt non-nil after Detailed=true sync")
	}
}

func TestSaveReportsBackfillSeverityFromSubmittedSuppressesChange(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)

	// Existing detailed report with empty severity and submitted_severity = medium.
	initial := platform.Report{
		Key:               "r-backfill",
		ProgramName:       "Acme",
		Title:             "IDOR",
		State:             platform.ReportNew,
		Severity:          "",
		SubmittedSeverity: platform.SeverityMedium,
		SeverityChanged:   false,
		SubmittedAt:       reportAt(1),
		Marker:            "m1",
		Detailed:          true,
	}
	if _, err := st.SaveReports(ctx, "gobugfree", []platform.Report{initial}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetReportsSynced(ctx, "gobugfree"); err != nil {
		t.Fatal(err)
	}

	// Backfilling Severity = "medium" without triage change updates severity silently.
	backfilled := initial
	backfilled.Severity = platform.SeverityMedium
	backfilled.Marker = "m2"
	ch, err := st.SaveReports(ctx, "gobugfree", []platform.Report{backfilled})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 0 {
		t.Fatalf("backfill emitted changes %+v, want none", ch)
	}
	if ns, err := st.ReportNotices(ctx); err != nil || len(ns) != 0 {
		t.Fatalf("backfill emitted notices %+v (%v), want none", ns, err)
	}
	rs, err := st.MyReports(ctx, ReportFilter{Platform: "gobugfree"})
	if err != nil || len(rs) != 1 {
		t.Fatalf("MyReports: %+v %v", rs, err)
	}
	if rs[0].Severity != platform.SeverityMedium || rs[0].SubmittedSeverity != platform.SeverityMedium || rs[0].SeverityChanged {
		t.Fatalf("after backfill: %+v", rs[0])
	}

	// Triage changing severity to high (SeverityChanged = true) still emits ReportChangeSeverity.
	triaged := backfilled
	triaged.Severity = platform.SeverityHigh
	triaged.SeverityChanged = true
	triaged.Marker = "m3"
	ch, err = st.SaveReports(ctx, "gobugfree", []platform.Report{triaged})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 1 || ch[0].Kind != ReportChangeSeverity || ch[0].From != platform.SeverityMedium || ch[0].To != platform.SeverityHigh {
		t.Fatalf("triage change = %+v, want severity medium->high", ch)
	}

	// Also verify direct jump from empty stored severity to high with SeverityChanged=true emits ReportChangeSeverity.
	initial2 := initial
	initial2.Key = "r-triage-direct"
	if _, err := st.SaveReports(ctx, "gobugfree", []platform.Report{initial2}); err != nil {
		t.Fatal(err)
	}
	triagedDirect := initial2
	triagedDirect.Severity = platform.SeverityHigh
	triagedDirect.SeverityChanged = true
	triagedDirect.Marker = "m2"
	ch, err = st.SaveReports(ctx, "gobugfree", []platform.Report{triagedDirect})
	if err != nil {
		t.Fatal(err)
	}
	if len(ch) != 1 || ch[0].Kind != ReportChangeSeverity || ch[0].From != "" || ch[0].To != platform.SeverityHigh {
		t.Fatalf("direct triage change = %+v, want severity \"\"->high", ch)
	}
}

// The program's new comments on a report are one notice, with how many and
// when the last was made; not the user's own, those read before, ones that
// predate them, those of a first read, or a muted report's.
func TestReportCommentNotices(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	theirs := func(day int) platform.ReportEvent {
		return platform.ReportEvent{At: reportAt(day), Kind: platform.EventCommentProgram}
	}
	bot := func(day int) platform.ReportEvent {
		return platform.ReportEvent{At: reportAt(day), Kind: platform.EventCommentProgram, From: platform.CommentAutomated}
	}
	mine := func(day int) platform.ReportEvent {
		return platform.ReportEvent{At: reportAt(day), Kind: platform.EventCommentYou}
	}
	r := platform.Report{Key: "r1", ProgramName: "Acme", Title: "XSS", State: platform.ReportNew, SubmittedAt: reportAt(1)}
	if err := st.SetReportsSynced(ctx, "hackerone"); err != nil {
		t.Fatal(err)
	}
	save := func(detailed bool, events ...platform.ReportEvent) string {
		t.Helper()
		r.Detailed, r.Events = detailed, events
		ch, err := st.SaveReports(ctx, "hackerone", []platform.Report{r})
		if err != nil {
			t.Fatal(err)
		}
		return changeKinds(ch)
	}
	for _, step := range []struct {
		name     string
		detailed bool
		events   []platform.ReportEvent
		want     string
	}{
		{"listed", false, nil, "new"},
		{"first details", true, []platform.ReportEvent{theirs(3)}, ""},
		{"nothing new", true, []platform.ReportEvent{theirs(3)}, ""},
		{"my own", true, []platform.ReportEvent{theirs(3), mine(4)}, ""},
		{"listing only", false, nil, ""},
		{"an older one shows up", true, []platform.ReportEvent{theirs(2), theirs(3), mine(4)}, ""},
		{"two new", true, []platform.ReportEvent{theirs(3), mine(4), theirs(5), theirs(6)}, "comment"},
		{"read again", true, []platform.ReportEvent{theirs(3), mine(4), theirs(5), theirs(6)}, ""},
		{"a bot's and a person's", true, []platform.ReportEvent{theirs(3), theirs(6), bot(7), theirs(8)}, "comment,bot_comment"},
	} {
		if got := save(step.detailed, step.events...); got != step.want {
			t.Errorf("%s: changes %q, want %q", step.name, got, step.want)
		}
	}
	ns, err := st.ReportNotices(ctx)
	if err != nil || len(ns) != 4 {
		t.Fatalf("notices: %+v %v", ns, err)
	}
	if n := ns[1]; n.Kind != ReportChangeComment || n.Comments != 2 || n.CommentAt == nil || !n.CommentAt.Equal(reportAt(6)) || n.From != "" || n.To != "" {
		t.Errorf("comment notice: %+v", n)
	}
	if n := ns[3]; n.Kind != ReportChangeBotComment || n.Comments != 1 || !n.CommentAt.Equal(reportAt(7)) {
		t.Errorf("bot comment notice: %+v", n)
	}
	if err := st.MuteReport(ctx, ns[0].Report.ID, true); err != nil {
		t.Fatal(err)
	}
	save(true, theirs(3), theirs(6), theirs(9))
	if ns, _ := st.ReportNotices(ctx); len(ns) != 4 {
		t.Errorf("a muted report's comment made a notice: %+v", ns)
	}
}

// A report's first program comment is news too, once its details have been
// read without any.
func TestFirstReportComment(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	r := platform.Report{Key: "r1", ProgramName: "Acme", Title: "XSS", State: platform.ReportNew, SubmittedAt: reportAt(1), Detailed: true}
	if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{r}); err != nil {
		t.Fatal(err)
	}
	r.Events = []platform.ReportEvent{{At: reportAt(2), Kind: platform.EventCommentProgram}}
	ch, err := st.SaveReports(ctx, "hackerone", []platform.Report{r})
	if err != nil {
		t.Fatal(err)
	}
	if got := changeKinds(ch); got != "comment" {
		t.Errorf("changes %q, want comment", got)
	}
}

// A state's notice keeps the platform's names beside the shared ones, and
// the end of a HackerOne retest, resolved both before and after, is news.
func TestReportStateNames(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := newTestStore(t, nil)
	if err := st.SetReportsSynced(ctx, "hackerone"); err != nil {
		t.Fatal(err)
	}
	r := platform.Report{Key: "r1", ProgramName: "Acme", Title: "XSS", SubmittedAt: reportAt(1)}
	for _, s := range [][2]string{{platform.ReportNew, "new"}, {platform.ReportNew, "needs-more-info"}, {platform.ReportTriaged, "pending-program-review"},
		{platform.ReportAccepted, "triaged"}, {platform.ReportResolved, "retesting"}, {platform.ReportResolved, "resolved"}, {platform.ReportResolved, "resolved"}} {
		r.State, r.RawState = s[0], s[1]
		if _, err := st.SaveReports(ctx, "hackerone", []platform.Report{r}); err != nil {
			t.Fatal(err)
		}
	}
	ns, err := st.ReportNotices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, n := range ns {
		got = append(got, n.Kind+" "+n.From+"/"+n.FromRaw+" "+n.To+"/"+n.ToRaw)
	}
	want := []string{"new / new/new", "state new/needs-more-info triaged/pending-program-review",
		"state triaged/pending-program-review accepted/triaged", "state accepted/triaged resolved/retesting",
		"state resolved/retesting resolved/resolved"}
	if !slices.Equal(got, want) {
		t.Errorf("notices:\n%q\nwant\n%q", got, want)
	}
}
