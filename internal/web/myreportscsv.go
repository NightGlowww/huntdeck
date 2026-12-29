package web

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The Reports list as a spreadsheet (/reports.csv): every report the
// filters keep, in the list's order, with the columns it shows (?cols=,
// from the column picker; all when not given). Private like the page: a
// read-only copy doesn't serve it.

// reportCSVLead are the columns every row starts with.
// The program first, as on every list.
var reportCSVLead = []string{"platform", "program", "program_handle", "report_id", "title", "url"}

// reportCSVColumns are each list column's CSV fields, by its key.
var reportCSVColumns = []struct {
	key    string
	header []string
	values func(store.MyReport, *time.Location) []string
}{
	{"sev", []string{"severity", "submitted_severity"}, func(r store.MyReport, _ *time.Location) []string {
		return []string{r.Severity, r.SubmittedSeverity}
	}},
	{"state", []string{"state", "platform_state"}, func(r store.MyReport, _ *time.Location) []string {
		return []string{r.State, r.RawState}
	}},
	{"bounty", []string{"earned"}, func(r store.MyReport, _ *time.Location) []string {
		var parts []string
		for _, a := range reports.ReportEarned(r) {
			parts = append(parts, strconv.FormatFloat(a.Value, 'f', -1, 64)+" "+a.Currency)
		}
		return []string{strings.Join(parts, "; ")}
	}},
	{"submitted", []string{"submitted"}, func(r store.MyReport, z *time.Location) []string {
		return []string{csvDate(&r.SubmittedAt, z)}
	}},
	{"activity", []string{"last_activity", "comments"}, func(r store.MyReport, z *time.Location) []string {
		return []string{csvDate(r.LastActivityAt, z), strconv.Itoa(r.Comments)}
	}},
	{"triaged", []string{"triaged"}, func(r store.MyReport, z *time.Location) []string {
		return []string{csvDate(r.TriagedAt, z)}
	}},
	{"closed", []string{"closed"}, func(r store.MyReport, z *time.Location) []string {
		return []string{csvDate(r.ClosedAt, z)}
	}},
}

func csvDate(t *time.Time, zone *time.Location) string {
	if t == nil {
		return ""
	}
	return t.In(zone).Format(time.DateOnly)
}

func (s *server) myReportsCSV(w http.ResponseWriter, r *http.Request) {
	all, err := s.Store.MyReports(r.Context(), store.ReportFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := r.URL.Query()
	zone := s.shownZone()
	_, quiet := s.quietAfter(r.Context())
	f := reportQueryFrom(q, "open", zone, s.Store.Now(), quiet)
	if f.review.err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid report filters.")
		return
	}
	var shown []store.MyReport
	for _, rep := range all {
		if f.match(rep, "") {
			shown = append(shown, rep)
		}
	}
	sortReports(shown, q.Get("sort"), q.Get("rev") == "1")
	want := map[string]bool{}
	for _, k := range strings.Split(q.Get("cols"), ",") {
		want[strings.TrimSpace(k)] = true
	}
	cols := reportCSVColumns[:0:0]
	for _, c := range reportCSVColumns {
		if q.Get("cols") == "" || want[c.key] {
			cols = append(cols, c)
		}
	}
	header := append([]string{}, reportCSVLead...)
	if q.Get("cols") == "" || want["state"] || want["feedback"] {
		header = append(header, feedbackColumns...)
	}
	for _, c := range cols {
		header = append(header, c.header...)
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="huntdeck-reports.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write(header)
	for _, rep := range shown {
		row := []string{rep.Platform, csvText(rep.ProgramName), csvText(rep.ProgramHandle), csvText(rep.Key), csvText(rep.Title), csvText(rep.URL)}
		if q.Get("cols") == "" || want["state"] || want["feedback"] {
			for _, v := range feedbackValues(rep) {
				row = append(row, csvText(v))
			}
		}
		for _, c := range cols {
			for _, v := range c.values(rep, zone) {
				row = append(row, csvText(v))
			}
		}
		if err := cw.Write(row); err != nil {
			return // the client went away
		}
	}
	cw.Flush()
}

var feedbackColumns = []string{
	"rejection_category", "rejection_reason", "triage_mode", "rating_feedback",
	"rating_justification", "points", "claimed_severity", "decided_severity",
	"claimed_cvss", "decided_cvss", "claimed_vector", "decided_vector",
	"feedback_historical", "first_rejected_at", "reopened", "reopened_at", "reopened_reason",
	"reopened_source", "post_closure_activity", "post_closure_at", "post_closure_reason", "post_closure_confidence", "has_retest", "last_decision_at", "decision_source", "reopened_then_rejected",
	"rejected_again_at", "needs_retest", "retest_revision", "retest_status", "retest_recorded_at", "last_retested_at",
	"retest_outcome", "artex_finding_id", "artex_task_id", "target_version",
	"evidence_ref", "blocked_reason", "hours_spent", "result_summary",
	"updated_at",
}

func feedbackValues(r store.MyReport) []string {
	date := func(at *time.Time) string {
		if at == nil {
			return ""
		}
		return at.UTC().Format(time.RFC3339Nano)
	}
	number := func(p *float64) string {
		if p == nil {
			return ""
		}
		return strconv.FormatFloat(*p, 'f', -1, 64)
	}
	points := ""
	if r.Points != nil {
		points = strconv.Itoa(*r.Points)
	}
	return []string{
		r.RejectionCategory, r.RejectionReason, r.TriageMode, r.Feedback,
		r.RatingJustification, points, r.ClaimedSeverity, r.DecidedSeverity,
		number(r.ClaimedCVSS), number(r.DecidedCVSS), r.ClaimedVector, r.DecidedVector,
		strconv.FormatBool(r.FeedbackHistorical), date(r.FirstRejectedAt), strconv.FormatBool(r.Reopened()), date(r.ReopenedAt), r.ReopenedReason, r.ReopenedSource,
		strconv.FormatBool(r.PostClosureAt != nil), date(r.PostClosureAt), r.PostClosureReason, r.PostClosureConfidence(), strconv.FormatBool(r.HasRetest),
		date(r.LastDecisionAt), r.DecisionSource, strconv.FormatBool(r.ReopenedThenRejected()), date(r.RejectedAgainAt),
		strconv.FormatBool(r.NeedsRetest()), strconv.Itoa(r.Revision), r.RetestStatus, date(r.RecordedAt), date(r.LastRetestedAt), r.RetestOutcome,
		r.ARTEXFindingID, r.ARTEXTaskID, r.TargetVersion, r.EvidenceRef,
		r.BlockedReason, number(r.HoursSpent), r.ResultSummary, date(&r.UpdatedAt),
	}
}
