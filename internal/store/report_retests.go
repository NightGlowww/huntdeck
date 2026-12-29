package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Retests are append-only local work records. External IDs are references
// only. Recording a result cannot modify a platform decision or run a task.
type ReportRetest struct {
	TimeUnknown    bool       `json:"-"` // input only: backfilled completion with no known test time
	Revision       int        `json:"retest_revision"`
	RecordedAt     *time.Time `json:"retest_recorded_at"`
	RetestStatus   string     `json:"retest_status"`
	LastRetestedAt *time.Time `json:"last_retested_at"`
	RetestOutcome  string     `json:"retest_outcome"`
	ARTEXFindingID string     `json:"artex_finding_id"`
	ARTEXTaskID    string     `json:"artex_task_id"`
	TargetVersion  string     `json:"target_version"`
	EvidenceRef    string     `json:"evidence_ref"`
	BlockedReason  string     `json:"blocked_reason"`
	HoursSpent     *float64   `json:"hours_spent"`
	ResultSummary  string     `json:"result_summary"`
}

var (
	ErrInvalidRetest  = errors.New("invalid report review")
	ErrRetestConflict = errors.New("report review revision changed")
)

func (r MyReport) NeedsRetest() bool {
	switch r.RetestStatus {
	case "pending", "in_progress", "blocked":
		return true
	}
	if r.GoneAt != nil || platform.ExcludedFromReview(r.State) || platform.ExcludedFromReview(r.RawState) {
		return false
	}
	reviewed := r.RecordedAt
	if r.RetestStatus == "completed" && r.LastRetestedAt != nil {
		reviewed = r.LastRetestedAt
	}
	if r.ReopenedAt != nil && (reviewed == nil || r.ReopenedAt.After(*reviewed)) {
		return true
	}
	return r.Revision == 0 && r.ReviewHint() != "" && (strings.EqualFold(r.RawState, "rejected") || r.State == "not_applicable")
}

// ReviewHint classifies the platform's reason for checking the documentation.
// It is never a verdict, priority score or instruction to run a test.
func (r MyReport) ReviewHint() string {
	s := strings.ToLower(strings.NewReplacer("_", " ", "-", " ").Replace(r.RejectionCategory + " " + r.RejectionReason))
	switch {
	case strings.Contains(s, "test data"), strings.Contains(s, "测试数据"), strings.Contains(s, "sample data"):
		return "data"
	case strings.Contains(s, "environment"), strings.Contains(s, "version changed"), strings.Contains(s, "环境变更"), strings.Contains(s, "版本变更"):
		return "version"
	case strings.Contains(s, "not verifiable"), strings.Contains(s, "not reproduc"), strings.Contains(s, "unable to reproduc"), strings.Contains(s, "unable to verify"), strings.Contains(s, "cannot reproduc"), strings.Contains(s, "unverifiable"), strings.Contains(s, "could not reproduc"), strings.Contains(s, "无法复现"), strings.Contains(s, "无法验证"):
		return "evidence"
	}
	return ""
}

func (v *ReportRetest) validate() error {
	if v.TimeUnknown && (v.RetestStatus != "completed" || v.LastRetestedAt != nil) {
		return ErrInvalidRetest
	}
	for _, p := range []*string{&v.ARTEXFindingID, &v.ARTEXTaskID, &v.TargetVersion, &v.EvidenceRef, &v.BlockedReason, &v.ResultSummary} {
		*p = strings.TrimSpace(*p)
		if !utf8.ValidString(*p) || strings.ContainsRune(*p, 0) || utf8.RuneCountInString(*p) > 1000 {
			return ErrInvalidRetest
		}
	}
	ref := regexp.MustCompile(`^[[:alnum:]][[:alnum:]_.:-]{0,127}$`)
	for _, s := range []string{v.ARTEXFindingID, v.ARTEXTaskID} {
		if s != "" && !ref.MatchString(s) {
			return ErrInvalidRetest
		}
	}
	if len(v.TargetVersion) > 256 || len(v.EvidenceRef) > 512 || len(v.BlockedReason) > 512 || v.Revision < 0 {
		return ErrInvalidRetest
	}
	if h := v.HoursSpent; h != nil && (*h < 0 || *h > 100000 || math.IsNaN(*h) || math.IsInf(*h, 0)) {
		return ErrInvalidRetest
	}
	switch v.RetestStatus {
	case "pending", "in_progress", "blocked", "skipped":
		if v.RetestOutcome != "" || v.LastRetestedAt != nil || v.RetestStatus == "blocked" && v.BlockedReason == "" {
			return ErrInvalidRetest
		}
	case "completed":
		switch v.RetestOutcome {
		case "overturned", "upheld", "inconclusive", "verified", "not_reproduced":
		default:
			return ErrInvalidRetest
		}
	default:
		return ErrInvalidRetest
	}
	return nil
}

// SaveReportRetest checks the revision in the same transaction as the
// append. Replaying an old result cannot overwrite newer work.
func (s *Store) SaveReportRetest(ctx context.Context, id int64, v ReportRetest) (ReportRetest, error) {
	if err := v.validate(); err != nil {
		return ReportRetest{}, err
	}
	err := s.Write(ctx, func(tx *Tx) error {
		var revision int
		var submitted string
		var last sql.NullString
		err := tx.tx.QueryRowContext(ctx, `SELECT r.submitted_at,COALESCE(t.revision,0),t.last_retested_at
   FROM my_reports r LEFT JOIN my_report_retests t ON t.report_id=r.id WHERE r.id=? ORDER BY t.revision DESC LIMIT 1`, id).Scan(&submitted, &revision, &last)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revision != v.Revision {
			return ErrRetestConflict
		}
		now := parseTS(tx.now)
		v.Revision++
		v.RecordedAt = &now
		if v.RetestStatus == "completed" && !v.TimeUnknown {
			if v.LastRetestedAt == nil {
				v.LastRetestedAt = &now
			} else if revision > 0 && !last.Valid {
				// An undated completion leaves its own date blank. It does not
				// erase the chronological boundary set by earlier dated work.
				if err := tx.tx.QueryRowContext(ctx, `SELECT MAX(last_retested_at) FROM my_report_retests WHERE report_id=? AND retest_status='completed'`, id).Scan(&last); err != nil {
					return err
				}
			}
			at := v.LastRetestedAt.UTC().Truncate(time.Millisecond)
			if at.Before(parseTS(submitted)) || at.After(now) || last.Valid && at.Before(parseTS(last.String)) {
				return ErrInvalidRetest
			}
			v.LastRetestedAt = &at
		} else if !v.TimeUnknown {
			v.LastRetestedAt = parseTSPtr(last)
		}
		if _, err = tx.tx.ExecContext(ctx, `INSERT INTO my_report_retests (report_id,revision,recorded_at,retest_status,last_retested_at,retest_outcome,
   artex_finding_id,artex_task_id,target_version,evidence_ref,blocked_reason,hours_spent,result_summary)
   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, v.Revision, tx.now, v.RetestStatus, tsPtr(v.LastRetestedAt), v.RetestOutcome, v.ARTEXFindingID, v.ARTEXTaskID, v.TargetVersion, v.EvidenceRef, v.BlockedReason, v.HoursSpent, v.ResultSummary); err != nil {
			return err
		}
		_, err = tx.tx.ExecContext(ctx, `UPDATE my_reports SET updated_at=? WHERE id=?`, tx.now, id)
		return err
	})
	if err != nil {
		return ReportRetest{}, err
	}
	return v, nil
}

func (s *Store) ReportRetests(ctx context.Context, id int64) ([]ReportRetest, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT revision,recorded_at,retest_status,last_retested_at,retest_outcome,artex_finding_id,
 artex_task_id,target_version,evidence_ref,blocked_reason,hours_spent,result_summary FROM my_report_retests WHERE report_id=? ORDER BY revision DESC`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []ReportRetest{}
	for rows.Next() {
		var v ReportRetest
		var recorded, last sql.NullString
		if err := rows.Scan(&v.Revision, &recorded, &v.RetestStatus, &last, &v.RetestOutcome, &v.ARTEXFindingID, &v.ARTEXTaskID, &v.TargetVersion, &v.EvidenceRef, &v.BlockedReason, &v.HoursSpent, &v.ResultSummary); err != nil {
			return nil, err
		}
		v.RecordedAt = parseTSPtr(recorded)
		v.LastRetestedAt = parseTSPtr(last)
		out = append(out, v)
	}
	return out, rows.Err()
}
