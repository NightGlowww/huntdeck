package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// ReportFeedback is the allow-list decoded from GObugfree's raw metadata.
// Unrelated platform JSON and submitted content never reach this projection.
type ReportFeedback struct {
	StatusLabels        map[string]string
	RejectionCategory   string
	RejectionReason     string
	TriageMode          string
	Feedback            string
	RatingJustification string
	Points              *int
	ClaimedSeverity     string
	DecidedSeverity     string
	ClaimedCVSS         *float64
	DecidedCVSS         *float64
	ClaimedVector       string
	DecidedVector       string
	Attachments         []platform.ReportAttachment
}

func (r MyReport) Reopened() bool             { return r.ReopenedAt != nil }
func (r MyReport) ReopenedThenRejected() bool { return r.RejectedAgainAt != nil }
func (r MyReport) LaterReopening() bool {
	return r.ReopenedAt != nil && r.RejectedAgainAt != nil && r.ReopenedAt.After(*r.RejectedAgainAt)
}

func (r MyReport) HasFeedback() bool {
	return r.RejectionCategory != "" || r.RejectionReason != "" || r.TriageMode != "" || r.Feedback != "" || r.RatingJustification != "" || r.Points != nil || r.DecidedSeverity != "" || r.ClaimedCVSS != nil || r.DecidedCVSS != nil || len(r.Attachments) > 0
}

type eventReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readReportEvents(ctx context.Context, q eventReader, id int64) ([]platform.ReportEvent, error) {
	rows, err := q.QueryContext(ctx, `SELECT at,kind,from_value,to_value,author,author_role,body,external_id,origin,attachments
    FROM my_report_events WHERE report_id=? ORDER BY at,rowid`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []platform.ReportEvent
	for rows.Next() {
		var e platform.ReportEvent
		var at, attachments string
		if err := rows.Scan(&at, &e.Kind, &e.From, &e.To, &e.Author, &e.AuthorRole, &e.Body, &e.ExternalID, &e.Origin, &attachments); err != nil {
			return nil, err
		}
		e.At = parseTS(at)
		if attachments != "[]" && attachments != "null" {
			if err := json.Unmarshal([]byte(attachments), &e.Attachments); err != nil {
				return nil, err
			}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GObugfree's JSON and HTML feeds can contain different slices of the
// timeline. Keep earlier public events across a partial view. Never reuse
// a legacy synthesized destination, or restore a disabled comment body.
func (t *Tx) mergeReportHistory(ctx context.Context, id int64, events []platform.ReportEvent) ([]platform.ReportEvent, error) {
	old, err := readReportEvents(ctx, t.tx, id)
	if err != nil || len(old) == 0 {
		return events, err
	}
	var omit bool
	if err = t.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM settings WHERE key=? AND value='0')`, SyncCommentsSetting).Scan(&omit); err != nil {
		return nil, err
	}
	merged := slices.Clone(events)
	for _, prior := range old {
		if prior.Origin == "" {
			// Legacy page states copied the current status into every event. A
			// refresh may replace them, but a metadata-only response cannot drop
			// previously visible replies or a genuine status-history record.
			switch {
			case strings.HasPrefix(prior.ExternalID, "status:"):
				prior.Origin = "status_history"
			case prior.Kind == platform.EventState:
				continue
			case len(events) > 0 && slices.ContainsFunc(events, func(e platform.ReportEvent) bool { return e.ExternalID != "" && e.ExternalID == prior.ExternalID }):
				continue
			default:
				prior.Origin = "legacy"
			}
		}
		if omit {
			prior.Body = ""
		}
		if slices.ContainsFunc(events, func(e platform.ReportEvent) bool {
			if prior.Origin == "listing_activity" && e.At.Truncate(time.Minute).Equal(prior.At.Truncate(time.Minute)) {
				return true
			}
			if e.ExternalID != "" && e.ExternalID == prior.ExternalID && !strings.HasPrefix(e.ExternalID, "activity-comment:") {
				return true
			}
			return e.At.Truncate(time.Millisecond).Equal(prior.At) && e.Kind == prior.Kind && strings.EqualFold(e.To, prior.To) && (e.Kind == platform.EventState || e.Author == prior.Author && e.Body == prior.Body)
		}) {
			continue
		}
		merged = append(merged, prior)
	}
	return merged, nil
}

func (t *Tx) replaceReportEvents(ctx context.Context, id int64, source string, events []platform.ReportEvent) error {
	if source == "gobugfree" {
		var err error
		events, err = t.mergeReportHistory(ctx, id, events)
		if err != nil {
			return err
		}
	}
	if _, err := t.tx.ExecContext(ctx, `DELETE FROM my_report_events WHERE report_id=?`, id); err != nil {
		return err
	}
	for _, e := range events {
		files, err := json.Marshal(e.Attachments)
		if err != nil {
			return err
		}
		if _, err = t.tx.ExecContext(ctx, `INSERT INTO my_report_events (report_id,at,kind,from_value,to_value,author,author_role,body,external_id,origin,attachments)
   VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, ts(e.At), e.Kind, e.From, e.To, e.Author, e.AuthorRole, e.Body, e.ExternalID, e.Origin, string(files)); err != nil {
			return err
		}
	}
	return t.storeDecisionHistory(ctx, id, events)
}

func (t *Tx) storeDecisionHistory(ctx context.Context, id int64, events []platform.ReportEvent) error {
	var state, raw string
	if err := t.tx.QueryRowContext(ctx, `SELECT state,raw_state FROM my_reports WHERE id=?`, id).Scan(&state, &raw); err != nil {
		return err
	}
	d := platform.DecisionHistory(events).ForReview(state, raw)
	_, err := t.tx.ExecContext(ctx, `UPDATE my_reports SET first_rejected_at=?,reopened_at=?,reopened_reason=?,reopened_source=?,
 last_decision_at=?,decision_source=?,rejected_again_at=?,first_reopened_at=?,first_rejected_again_at=?,post_closure_at=?,post_closure_reason=?,decision_version=2 WHERE id=?`,
		tsPtr(d.FirstRejectedAt), tsPtr(d.ReopenedAt), d.ReopenedReason, d.ReopenedSource, tsPtr(d.LastDecisionAt), d.DecisionSource, tsPtr(d.RejectedAgainAt), tsPtr(d.FirstReopenedAt), tsPtr(d.FirstRejectedAgainAt), tsPtr(d.PostClosureAt), d.PostClosureReason, id)
	return err
}

// Body versions start at the first observed, opted-in text. A repeated
// fetch does not create another version. A later reversion does.
type ReportVersion struct {
	Version           int
	ObservedAt        time.Time
	Body, PoC, Impact string
}

func (t *Tx) recordReportVersion(ctx context.Context, id int64, body, poc, impact string) error {
	if body == "" && poc == "" && impact == "" {
		return nil
	}
	_, err := t.tx.ExecContext(ctx, `WITH latest AS (SELECT version,body,poc,impact FROM my_report_versions WHERE report_id=?1 ORDER BY version DESC LIMIT 1)
 INSERT INTO my_report_versions(report_id,version,observed_at,body,poc,impact)
 SELECT ?1,COALESCE((SELECT version FROM latest),0)+1,?2,?3,?4,?5
 WHERE NOT EXISTS(SELECT 1 FROM latest WHERE body=?3 AND poc=?4 AND impact=?5)`, id, t.now, body, poc, impact)
	return err
}

func (s *Store) ReportVersions(ctx context.Context, id int64) ([]ReportVersion, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT version,observed_at,body,poc,impact FROM my_report_versions WHERE report_id=? ORDER BY version`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReportVersion
	for rows.Next() {
		var v ReportVersion
		var at string
		if err := rows.Scan(&v.Version, &at, &v.Body, &v.PoC, &v.Impact); err != nil {
			return nil, err
		}
		v.ObservedAt = parseTS(at)
		out = append(out, v)
	}
	return out, rows.Err()
}

// ReportEvidenceData is private input to the redacted export. Only its
// projection in reports.Evidence can cross the export boundary.
type ReportEvidenceData struct {
	Report     MyReport
	Rejections []ReportRejection
	Retests    []ReportRetest
	Events     []MyReportEvent
	Versions   []ReportVersion
}

func (s *Store) ReportEvidence(ctx context.Context, id int64) (ReportEvidenceData, error) {
	var data ReportEvidenceData
	var err error
	data.Report, err = s.MyReportByID(ctx, id)
	if err == nil {
		data.Events, err = s.MyReportEvents(ctx, id)
	}
	if err == nil {
		data.Versions, err = s.ReportVersions(ctx, id)
	}
	if err == nil {
		data.Rejections, err = s.ReportRejections(ctx, id)
	}
	if err == nil {
		data.Retests, err = s.ReportRetests(ctx, id)
	}
	return data, err
}

// Advancing a listing timestamp is evidence of activity, not evidence of
// another rejection. Only compare to an already observed terminal listing.
// HTML timestamps have minute precision, so a matching event wins.
func newPostDecisionActivity(source string, r platform.Report, old *storedReport) bool {
	if source != "gobugfree" || old == nil || !old.detailed || !old.lastActivityAt.Valid || r.LastActivityAt == nil ||
		!r.LastActivityAt.Truncate(time.Millisecond).After(parseTS(old.lastActivityAt.String)) {
		return false
	}
	switch strings.ToLower(old.rawState) {
	case "rejected", "closed", "duplicate", "fixed", "resolved", "out_of_scope", "informative", "spam", "accepted_risk":
	default:
		return false
	}
	for _, e := range r.Events {
		if e.At.Truncate(time.Minute).Equal(r.LastActivityAt.Truncate(time.Minute)) {
			return false
		}
	}
	return true
}

type ReportRejection struct {
	Revision   int        `json:"revision"`
	ObservedAt time.Time  `json:"observed_at"`
	DecisionAt *time.Time `json:"decision_at"`
	Category   string     `json:"rejection_category"`
	Reason     string     `json:"rejection_reason"`
}

// Only store an explanation when the platform actually supplied it.
// Missing parts of an earlier rejection are never filled from a later one.
func (t *Tx) recordRejection(ctx context.Context, id int64, raw json.RawMessage) error {
	var f ReportFeedback
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	if f.RejectionCategory == "" && f.RejectionReason == "" {
		return nil
	}
	_, err := t.tx.ExecContext(ctx, `WITH latest AS (
 SELECT revision, category, reason, decision_at FROM my_report_rejections WHERE report_id=?1 ORDER BY revision DESC LIMIT 1)
 INSERT INTO my_report_rejections(report_id,revision,observed_at,decision_at,category,reason)
 SELECT ?1, COALESCE((SELECT revision FROM latest),0)+1,?2,
 CASE WHEN first_rejected_at IS NOT NULL AND lower(raw_state)='rejected' THEN last_decision_at END,?3,?4
 FROM my_reports WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM latest WHERE category=?3 AND reason=?4 AND
 (decision_at IS last_decision_at OR last_decision_at IS NULL OR lower(raw_state)<>'rejected'))`, id, t.now, f.RejectionCategory, f.RejectionReason)
	return err
}

func (s *Store) ReportRejections(ctx context.Context, id int64) ([]ReportRejection, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT revision,observed_at,decision_at,category,reason FROM my_report_rejections WHERE report_id=? ORDER BY revision DESC`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []ReportRejection{}
	for rows.Next() {
		var entry ReportRejection
		var at string
		var decision sql.NullString
		if err := rows.Scan(&entry.Revision, &at, &decision, &entry.Category, &entry.Reason); err != nil {
			return nil, err
		}
		entry.ObservedAt = parseTS(at)
		entry.DecisionAt = parseTSPtr(decision)
		out = append(out, entry)
	}
	return out, rows.Err()
}

// Timeline keeps both feed records in storage, but presents a mirrored
// submission once, at the precise list timestamp. Never collapse a later
// re-submission or discard a reply attached to a status change.
func (r MyReport) Timeline(events []MyReportEvent) []MyReportEvent {
	out := slices.Clone(events)
	if r.Platform == "gobugfree" {
		initial := func(e MyReportEvent) bool {
			return e.Origin == "platform_page" && e.Kind == platform.EventState && strings.EqualFold(e.To, "submitted") && e.At.Truncate(time.Minute).Equal(r.SubmittedAt.Truncate(time.Minute))
		}
		hasSubmission := slices.ContainsFunc(out, func(e MyReportEvent) bool { return initial(e) && strings.HasPrefix(e.ExternalID, "submitted:") })
		if hasSubmission {
			out = slices.DeleteFunc(out, func(e MyReportEvent) bool {
				return initial(e) && strings.HasPrefix(e.ExternalID, "transition:") && e.Body == "" && len(e.Attachments) == 0
			})
		}
		for i, e := range out {
			if e.Kind == platform.EventState {
				out[i].PlatformLabel = r.StatusLabels[e.ExternalID]
			}
		}
	}
	if r.Reopened() && !slices.ContainsFunc(out, func(e MyReportEvent) bool {
		return r.ReopenedAt.Equal(e.At) && platform.EventType(e.Kind, e.From, e.To) == platform.EventReopened
	}) {
		out = append(out, MyReportEvent{At: *r.ReopenedAt, Kind: platform.EventReopened, Origin: r.ReopenedSource})
		slices.SortStableFunc(out, func(a, b MyReportEvent) int { return a.At.Compare(b.At) })
	}
	return out
}

// RefreshReportDecisions upgrades stored projections without changing a
// raw event, sending a notice, refreshing a platform or dating a new action.
func (s *Store) RefreshReportDecisions(ctx context.Context) error {
	const pending = `SELECT id FROM my_reports WHERE decision_version<2 AND detail_at IS NOT NULL`
	var present bool
	if err := s.db.R.QueryRowContext(ctx, "SELECT EXISTS("+pending+")").Scan(&present); err != nil || !present {
		return err
	}
	return s.Write(ctx, func(t *Tx) error {
		rows, err := t.tx.QueryContext(ctx, pending)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err = rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err = rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			events, err := readReportEvents(ctx, t.tx, id)
			if err != nil {
				return err
			}
			// Pre-v2.19 GObugfree HTML copied the final status into old rows.
			// Such entries remain visible but cannot establish a decision.
			var source string
			if err = t.tx.QueryRowContext(ctx, `SELECT platform FROM my_reports WHERE id=?`, id).Scan(&source); err != nil {
				return err
			}
			if source == "gobugfree" {
				events = slices.DeleteFunc(events, func(e platform.ReportEvent) bool {
					return e.Kind == platform.EventState && e.Origin == "" && !strings.HasPrefix(e.ExternalID, "status:")
				})
			}
			if err = t.storeDecisionHistory(ctx, id, events); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r MyReport) PostClosureConfidence() string {
	if r.PostClosureAt != nil {
		return "low"
	}
	return ""
}
