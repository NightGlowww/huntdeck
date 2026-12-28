package web

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

type apiReportFeedback struct {
	FeedbackHistorical  bool                        `json:"feedback_historical"`
	RejectionCategory   string                      `json:"rejection_category"`
	RejectionReason     string                      `json:"rejection_reason"`
	TriageMode          string                      `json:"triage_mode"`
	RatingFeedback      string                      `json:"rating_feedback"`
	RatingJustification string                      `json:"rating_justification"`
	Points              *int                        `json:"points"`
	ClaimedSeverity     string                      `json:"claimed_severity"`
	DecidedSeverity     string                      `json:"decided_severity"`
	ClaimedCVSS         *float64                    `json:"claimed_cvss"`
	DecidedCVSS         *float64                    `json:"decided_cvss"`
	ClaimedVector       string                      `json:"claimed_vector"`
	DecidedVector       string                      `json:"decided_vector"`
	Attachments         []platform.ReportAttachment `json:"attachments"`
}

func feedbackJSON(r store.MyReport) apiReportFeedback {
	return apiReportFeedback{FeedbackHistorical: r.FeedbackHistorical,
		RejectionCategory: r.RejectionCategory, RejectionReason: r.RejectionReason, TriageMode: r.TriageMode, RatingFeedback: r.Feedback,
		RatingJustification: r.RatingJustification, Points: r.Points, ClaimedSeverity: r.ClaimedSeverity, DecidedSeverity: r.DecidedSeverity,
		ClaimedCVSS: r.ClaimedCVSS, DecidedCVSS: r.DecidedCVSS, ClaimedVector: r.ClaimedVector, DecidedVector: r.DecidedVector, Attachments: nonNil(r.Attachments),
	}
}

// Make a derived reopening visible without changing the original comment,
// assignment or state. It is never fed back into syncs or notifications.
func reviewTimeline(r store.MyReport, events []store.MyReportEvent) []store.MyReportEvent {
	if !r.Reopened() {
		return events
	}
	for _, e := range events {
		if r.ReopenedAt.Equal(e.At) && platform.EventType(e.Kind, e.From, e.To) == platform.EventReopened {
			return events
		}
	}
	out := append(slices.Clone(events), store.MyReportEvent{At: *r.ReopenedAt, Kind: platform.EventReopened, Origin: r.ReopenedSource})
	slices.SortStableFunc(out, func(a, b store.MyReportEvent) int { return a.At.Compare(b.At) })
	return out
}

type apiRetestRequest struct {
	Revision       *int       `json:"retest_revision"`
	Status         string     `json:"retest_status"`
	LastRetestedAt *time.Time `json:"last_retested_at,omitempty"`
	Outcome        string     `json:"retest_outcome,omitempty"`
	FindingID      string     `json:"artex_finding_id,omitempty"`
	TaskID         string     `json:"artex_task_id,omitempty"`
	TargetVersion  string     `json:"target_version,omitempty"`
	EvidenceRef    string     `json:"evidence_ref,omitempty"`
	BlockedReason  string     `json:"blocked_reason,omitempty"`
	HoursSpent     *float64   `json:"hours_spent,omitempty"`
	ResultSummary  string     `json:"result_summary,omitempty"`
}

func (s *server) apiSaveRetest(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid report ID")
		return
	}
	var in apiRetestRequest
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil || d.Decode(&struct{}{}) != io.EOF || in.Revision == nil {
		writeJSONError(w, http.StatusBadRequest, "send one review with retest_revision and retest_status")
		return
	}
	saved, err := s.Store.SaveReportRetest(r.Context(), id, store.ReportRetest{
		Revision: *in.Revision, RetestStatus: in.Status, LastRetestedAt: in.LastRetestedAt, RetestOutcome: in.Outcome,
		ARTEXFindingID: in.FindingID, ARTEXTaskID: in.TaskID, TargetVersion: in.TargetVersion, EvidenceRef: in.EvidenceRef,
		BlockedReason: in.BlockedReason, HoursSpent: in.HoursSpent, ResultSummary: in.ResultSummary})
	switch {
	case errors.Is(err, store.ErrInvalidRetest):
		writeJSONError(w, http.StatusBadRequest, "invalid retest status, outcome, date or record")
	case errors.Is(err, store.ErrRetestConflict):
		writeJSONError(w, http.StatusConflict, "review changed, read the current report first")
	case errors.Is(err, store.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "report not found")
	case err != nil:
		s.apiServerError(w, r, err)
	default:
		writeJSON(w, http.StatusOK, saved)
	}
}

func (s *server) saveRetest(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid review record.")
		return
	}
	f := r.PostForm
	rev, err := strconv.Atoi(f.Get("revision"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid review record.")
		return
	}
	v := store.ReportRetest{Revision: rev, RetestStatus: f.Get("status"), RetestOutcome: f.Get("outcome"),
		ARTEXFindingID: f.Get("finding"), ARTEXTaskID: f.Get("task"), TargetVersion: f.Get("target_version"),
		EvidenceRef: f.Get("evidence_ref"), BlockedReason: f.Get("blocked_reason"), ResultSummary: f.Get("result_summary")}
	if v.RetestStatus != "completed" {
		v.RetestOutcome = ""
	}
	if h := f.Get("hours"); h != "" {
		hours, err := strconv.ParseFloat(h, 64)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Invalid review record.")
			return
		}
		v.HoursSpent = &hours
	}
	if when := f.Get("retested_at"); when != "" && v.RetestStatus == "completed" {
		at, err := time.ParseInLocation("2006-01-02T15:04", when, s.shownZone())
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Invalid review record.")
			return
		}
		v.LastRetestedAt = &at
	}
	_, err = s.Store.SaveReportRetest(r.Context(), id, v)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.renderError(w, r, http.StatusNotFound, "No such report.")
	case errors.Is(err, store.ErrRetestConflict):
		s.renderError(w, r, http.StatusConflict, "A newer review was saved. Reload the report before saving again.")
	case errors.Is(err, store.ErrInvalidRetest):
		s.renderError(w, r, http.StatusBadRequest, "Check the result, time, reference IDs and reason for blocking.")
	case err != nil:
		s.serverError(w, r, err)
	default:
		http.Redirect(w, r, "/reports/"+strconv.FormatInt(id, 10)+"#retest", http.StatusSeeOther)
	}
}

func (s *server) apiReportEvidence(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	q := r.URL.Query()
	format := q.Get("format")
	if !ok || len(q["format"]) > 1 || format != "" && format != "json" && format != "markdown" {
		writeJSONError(w, http.StatusBadRequest, "expected a positive report ID and format json or markdown")
		return
	}
	data, err := s.Store.ReportEvidence(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "report not found")
		return
	}
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	evidence := reports.RedactedEvidence(data)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "markdown" {
		w.Header().Set("Content-Disposition", `attachment; filename="huntdeck-evidence.md"`)
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = io.WriteString(w, evidence.Markdown())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="huntdeck-evidence.json"`)
	writeJSON(w, http.StatusOK, evidence)
}
