package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func TestReportFeedbackSurvivesListing(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, nil)
	row := platform.Report{Key: "sample", State: platform.ReportNotApplicable, RawState: "rejected", SubmittedAt: reportAt(1), Detailed: true, Marker: "detail",
		Raw: json.RawMessage(`{"status":"rejected","rejectionCategory":"Not verifiable","rejectionReason":"Sample unavailable","points":0,"triageMode":"managed","decidedSeverity":"low"}`)}
	save := func() {
		t.Helper()
		if _, err := st.SaveReports(ctx, "gobugfree", []platform.Report{row}); err != nil {
			t.Fatal(err)
		}
	}
	save()
	row.Detailed = false
	row.Raw = json.RawMessage(`{"status":"rejected","updatedAt":"2026-03-25T10:00:00Z"}`)
	save()
	var raw string
	if err := st.db.R.QueryRowContext(ctx, `SELECT raw FROM my_reports WHERE report_key='sample'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		t.Fatal(err)
	}
	if fields["rejectionCategory"] != "Not verifiable" || fields["rejectionReason"] != "Sample unavailable" || fields["triageMode"] != "managed" || fields["decidedSeverity"] != "low" || fields["points"] != float64(0) || fields["updatedAt"] == nil {
		t.Errorf("listing replaced detail: %s", raw)
	}
}

func TestReportRetestAndVersions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t, func() time.Time { return reportAt(12) })
	r := platform.Report{Key: "x", State: platform.ReportNotApplicable, RawState: "rejected", SubmittedAt: reportAt(1), Detailed: true, Body: "first", BodySynced: true, Raw: json.RawMessage(`{"rejectionCategory":"Not verifiable","points":0}`), Events: []platform.ReportEvent{
		{At: reportAt(2), Kind: platform.EventState, To: "rejected", Origin: "status_history"},
		{At: reportAt(3), Kind: platform.EventAssignment, Origin: "activity"},
	}}
	save := func() MyReport {
		t.Helper()
		if _, err := st.SaveReports(ctx, "gobugfree", []platform.Report{r}); err != nil {
			t.Fatal(err)
		}
		rs, err := st.MyReports(ctx, ReportFilter{})
		if err != nil || len(rs) != 1 {
			t.Fatal(err)
		}
		return rs[0]
	}
	first := save()
	if !first.NeedsRetest() || first.Reopened() || first.PostClosureReason != "assignment_after_terminal" || first.ReopenedThenRejected() || first.Points == nil || *first.Points != 0 {
		t.Fatalf("first projection: %+v", first)
	}
	save()
	r.Body = "second"
	r.Events = []platform.ReportEvent{{At: reportAt(4), Kind: platform.EventState, From: "triaging", To: "rejected", Origin: "platform_page"}}
	current := save()
	if current.ReopenedThenRejected() || current.FirstRejectedAt == nil || !current.FirstRejectedAt.Equal(reportAt(2)) || current.PostClosureAt != nil {
		t.Errorf("assignment created a false cycle or earlier events were lost: %+v", current.ReportDecisions)
	}
	if v, err := st.ReportVersions(ctx, current.ID); err != nil || len(v) != 2 || v[1].Body != "second" {
		t.Fatalf("versions=%v, err=%v", v, err)
	}
	if _, err := st.SaveReportRetest(ctx, current.ID, ReportRetest{RetestStatus: "completed"}); !errors.Is(err, ErrInvalidRetest) {
		t.Fatalf("accepted missing outcome: %v", err)
	}
	v, err := st.SaveReportRetest(ctx, current.ID, ReportRetest{RetestStatus: "pending", ARTEXTaskID: "local-1"})
	if err != nil || v.Revision != 1 || v.LastRetestedAt != nil {
		t.Fatalf("pending=%v %v", v, err)
	}
	if _, err = st.SaveReportRetest(ctx, current.ID, ReportRetest{RetestStatus: "skipped"}); !errors.Is(err, ErrRetestConflict) {
		t.Fatalf("stale revision: %v", err)
	}
	v.RetestStatus = "completed"
	v.RetestOutcome = "upheld"
	if _, err = st.SaveReportRetest(ctx, current.ID, v); err != nil {
		t.Fatal(err)
	}
	r.Detailed = false
	r.BodySynced = false
	r.Raw = nil
	r.Events = nil
	current = save()
	if current.NeedsRetest() || current.LastRetestedAt == nil || current.RetestOutcome != "upheld" || current.ARTEXTaskID != "local-1" {
		t.Fatalf("retained review=%+v", current.ReportRetest)
	}
	if _, err := st.ClearStoredReportBodies(ctx); err != nil {
		t.Fatal(err)
	}
	if v, err := st.ReportVersions(ctx, current.ID); err != nil || len(v) != 0 {
		t.Fatalf("history leaked after deletion: %v", err)
	}
	if history, err := st.ReportRetests(ctx, current.ID); err != nil || len(history) != 2 {
		t.Fatalf("lost retest history: %v", err)
	}
}

func TestReportActivityWithoutChangedPlatformState(t *testing.T) {
	ctx := t.Context()
	st := newTestStore(t, nil)
	at := reportAt(2).Add(550 * time.Microsecond)
	r := platform.Report{Key: "unchanged", RawState: "rejected", State: platform.ReportNotApplicable, SubmittedAt: reportAt(1), LastActivityAt: &at, Detailed: true, Marker: "m1",
		Events: []platform.ReportEvent{{At: at, Kind: platform.EventState, To: "rejected", Origin: "status_history"}}}
	save := func() MyReport {
		t.Helper()
		if _, err := st.SaveReports(ctx, "gobugfree", []platform.Report{r}); err != nil {
			t.Fatal(err)
		}
		rs, err := st.MyReports(ctx, ReportFilter{})
		if err != nil || len(rs) != 1 {
			t.Fatal(err)
		}
		return rs[0]
	}
	first := save()
	if first.Reopened() {
		t.Fatal("initial rejection was treated as a reopening")
	}
	r.Detailed = false
	r.Events = nil
	if save().Reopened() {
		t.Fatal("sub-millisecond round trip generated a false reopening")
	}
	at = reportAt(4)
	r.Events = nil
	r.Detailed = false
	got := save()
	if got.RawState != "rejected" || got.Reopened() || got.NeedsRetest() || got.ReopenedThenRejected() || got.PostClosureAt == nil || !got.PostClosureAt.Equal(at) || !got.LastDecisionAt.Equal(reportAt(2)) {
		t.Fatalf("invalid activity inference: %+v", got.ReportDecisions)
	}
	r.Detailed = true
	r.Events = []platform.ReportEvent{{At: at, Kind: platform.EventState, To: "rejected", Origin: "status_history"}}
	if got = save(); got.Reopened() || got.PostClosureAt != nil {
		t.Fatal("authoritative, same-time rejection did not replace inferred signal")
	}
}

func TestRejectionSurvivesReopening(t *testing.T) {
	st := newTestStore(t, nil)
	ctx := t.Context()
	r := platform.Report{Key: "r", State: "not_applicable", RawState: "rejected", Detailed: true, SubmittedAt: reportAt(1), Raw: json.RawMessage(`{"rejectionCategory":"Not verifiable","rejectionReason":"First reason"}`), Events: []platform.ReportEvent{{At: reportAt(2), Kind: "state", To: "rejected", Origin: "status_history"}}}
	save := func() MyReport {
		t.Helper()
		if _, err := st.SaveReports(ctx, "gobugfree", []platform.Report{r}); err != nil {
			t.Fatal(err)
		}
		rs, err := st.MyReports(ctx, ReportFilter{})
		if err != nil || len(rs) != 1 {
			t.Fatal(err)
		}
		return rs[0]
	}
	save()
	save()
	r.State, r.RawState, r.Raw = "triaged", "triaging", json.RawMessage(`{"status":"triaging"}`)
	r.Events = []platform.ReportEvent{{At: reportAt(3), Kind: "state", From: "rejected", To: "triaging", Origin: "status_history"}}
	if open := save(); !open.FeedbackHistorical || open.RejectionReason != "First reason" || !open.Reopened() || open.ReopenedThenRejected() {
		t.Fatal("lost prior rejection or confused with current decision")
	}
	r.State, r.RawState, r.Raw = "not_applicable", "rejected", json.RawMessage(`{"rejectionCategory":"Environment changed","rejectionReason":"Second reason"}`)
	r.Events = []platform.ReportEvent{{At: reportAt(4), Kind: "state", From: "triaging", To: "rejected", Origin: "status_history"}}
	final := save()
	if final.FeedbackHistorical || !final.ReopenedThenRejected() || final.RejectionReason != "Second reason" {
		t.Fatal("rejection history was not refreshed")
	}
	log, err := st.ReportRejections(ctx, final.ID)
	if err != nil || len(log) != 2 || log[1].Reason != "First reason" || log[0].Reason != "Second reason" || log[0].DecisionAt == nil || !log[0].DecisionAt.Equal(reportAt(4)) {
		t.Fatalf("wrong history: %v, %v", log, err)
	}
}

func TestMirroredSubmissionAndUnknownCaption(t *testing.T) {
	at := reportAt(1).Add(5 * time.Second)
	r := MyReport{SubmittedAt: at, Platform: "gobugfree"}
	r.StatusLabels = map[string]string{"transition:1": "Awaiting documentation"}
	events := []MyReportEvent{
		{Kind: "state", To: "Submitted", Origin: "platform_page", At: at.Truncate(time.Minute), ExternalID: "transition:0"},
		{Kind: "state", To: "submitted", Origin: "platform_page", At: at, ExternalID: "submitted:0"},
		{Kind: "state", Origin: "platform_page", At: reportAt(2), ExternalID: "transition:1"},
		{Kind: "state", To: "submitted", Origin: "platform_page", At: reportAt(3), ExternalID: "transition:2"},
	}
	got := r.Timeline(events)
	if len(got) != 3 || !got[0].At.Equal(at) || got[1].PlatformLabel != "Awaiting documentation" || got[1].To != "" || events[0].ExternalID != "transition:0" {
		t.Fatalf("wrong presentation: %+v", got)
	}
}

func TestRetestHistoryKeepsKnownTimeBound(t *testing.T) {
	st := newTestStore(t, func() time.Time { return reportAt(10) })
	ctx := t.Context()
	row := platform.Report{Key: "ordering", State: platform.ReportNotApplicable, RawState: "rejected", SubmittedAt: reportAt(1), Detailed: true}
	if _, err := st.SaveReports(ctx, "fake", []platform.Report{row}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.MyReports(ctx, ReportFilter{})
	if err != nil || len(rows) != 1 {
		t.Fatalf("fixture: %v", err)
	}
	appendResult := func(rev int, at *time.Time, unknown bool) error {
		_, err := st.SaveReportRetest(ctx, rows[0].ID, ReportRetest{Revision: rev, RetestStatus: "completed", RetestOutcome: "not_reproduced", LastRetestedAt: at, TimeUnknown: unknown})
		return err
	}
	known, earlier := reportAt(5), reportAt(4)
	if err := appendResult(0, &known, false); err != nil {
		t.Fatal(err)
	}
	if err := appendResult(1, nil, true); err != nil {
		t.Fatal(err)
	}
	if err := appendResult(2, &earlier, false); !errors.Is(err, ErrInvalidRetest) {
		t.Fatalf("an unknown time bypassed the last known completion date: %v", err)
	}
	if err := appendResult(2, nil, false); err != nil {
		t.Fatal(err)
	}
	r, err := st.ReportRetests(ctx, rows[0].ID)
	if err != nil || len(r) != 3 || r[0].LastRetestedAt == nil || !r[0].LastRetestedAt.Equal(reportAt(10)) || r[1].LastRetestedAt != nil || r[1].RecordedAt == nil || r[2].LastRetestedAt == nil || !r[2].LastRetestedAt.Equal(known) {
		t.Fatalf("review history: %+v %v", r, err)
	}
}

func TestRefreshReportDecisions(t *testing.T) {
	st := newTestStore(t, nil)
	ctx := t.Context()
	row := platform.Report{Key: "sample", State: "duplicate", RawState: "unresolved (duplicate)", SubmittedAt: reportAt(1), Detailed: true, Marker: "data",
		Events: []platform.ReportEvent{{At: reportAt(2), Kind: "state", To: "duplicate"}, {At: reportAt(2).Add(6 * time.Second), Kind: "comment_program", AuthorRole: "triage", Body: "message"}}}
	if _, err := st.SaveReports(ctx, "fake", []platform.Report{row}); err != nil {
		t.Fatal(err)
	}
	exec(t, st, `UPDATE my_reports SET decision_version=1,reopened_source='inferred',reopened_reason='comment_after_terminal',reopened_at=last_decision_at,post_closure_at=NULL, post_closure_reason=''`)
	for range 2 {
		if err := st.RefreshReportDecisions(ctx); err != nil {
			t.Fatal(err)
		}
		rs, err := st.MyReports(ctx, ReportFilter{})
		if err != nil || len(rs) != 1 {
			t.Fatal(err)
		}
		r := rs[0]
		if r.Reopened() || r.NeedsRetest() || r.ReopenedSource != "" || r.ReopenedReason != "" || r.PostClosureAt == nil || r.PostClosureReason != "comment_after_terminal" {
			t.Fatalf("stale reopen projection %+v", r.ReportDecisions)
		}
		var v, ev int
		if err := st.db.R.QueryRowContext(ctx, `SELECT decision_version,(SELECT count(*) FROM my_report_events) FROM my_reports`).Scan(&v, &ev); err != nil || v != 2 || ev != 2 {
			t.Fatal("backfill did not retain event evidence")
		}
		if _, err := st.SaveReportRetest(ctx, r.ID, ReportRetest{RetestStatus: "completed", TimeUnknown: true, RetestOutcome: "not_reproduced", Revision: r.Revision}); err != nil {
			t.Fatal(err)
		}
		v2, err := st.MyReportByID(ctx, r.ID)
		if err != nil || !v2.HasRetest || v2.LastRetestedAt != nil || v2.RecordedAt == nil {
			t.Fatal("unknown date lost or substituted")
		}
	}
	if !(MyReport{State: "duplicate", ReportRetest: ReportRetest{RetestStatus: "pending"}}).NeedsRetest() {
		t.Fatal("explicit task lost")
	}
}
