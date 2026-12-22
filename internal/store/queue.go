package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
)

// HuntQueueRow is one materialised row of the queue.
type HuntQueueRow struct {
	ProgramID int64
	Platform  string
	Handle    string
	Name      string
	Kind      string
	Value     string
	Apex      string
	Score     float64
	Gate      string
	Reasons   []huntqueue.Reason
	// Factors is the score's breakdown, computed with it: what each input did
	// to the number, so a reader can ask "why 68" without the inputs.
	Factors    []huntqueue.Factor
	Ready      bool
	ArtexReady bool
	ComputedAt time.Time
}

// QueueFilter applies before representative selection and pagination.
type QueueFilter struct {
	Platform      string
	Program       string // canonical platform/handle, always bound as two SQL values
	Kind          string
	Paying        bool // API v1 contract: targets on programs that pay bounties
	BountyOnly    bool // currently bounty-eligible targets on paying programs
	Ready         bool // only targets ready to test immediately (huntqueue.IsReady)
	Artex         bool // only targets execution-ready for ARTEX (huntqueue.IsArtexReady)
	OnePerProgram bool
	Scanned       string
	Added         string
}

func (f QueueFilter) whereAt(now time.Time) (string, []any) {
	var clauses []string
	var args []any
	if f.Platform != "" {
		clauses = append(clauses, "p.platform = ?")
		args = append(args, f.Platform)
	}
	if f.Program != "" {
		platform, handle, ok := strings.Cut(f.Program, "/")
		if !ok || platform == "" || handle == "" {
			clauses = append(clauses, "0")
		} else {
			clauses = append(clauses, "p.platform = ? AND p.handle = ?")
			args = append(args, platform, handle)
		}
	}
	if f.Kind != "" {
		clauses = append(clauses, "q.kind = ?")
		args = append(args, f.Kind)
	}
	if f.Paying {
		clauses = append(clauses, "p.offers_bounty = 1")
	}
	if f.BountyOnly {
		clauses = append(clauses, "p.offers_bounty = 1 AND "+queueTargetPaidSQL)
	}
	if f.Ready {
		clauses = append(clauses, "q.ready = 1")
	}
	if f.Artex {
		clauses = append(clauses, "q.artex_ready = 1")
	}
	switch f.Scanned {
	case "yes":
		clauses = append(clauses, "EXISTS (SELECT 1 FROM scan_handoffs h WHERE (h.target = q.value OR h.target = q.apex) AND h.state <> 'skipped')")
	case "no":
		clauses = append(clauses, "NOT EXISTS (SELECT 1 FROM scan_handoffs h WHERE (h.target = q.value OR h.target = q.apex) AND h.state <> 'skipped')")
	}
	if days, ok := AddedDays(f.Added); ok {
		clauses = append(clauses, "ts.added_at >= ?")
		args = append(args, now.AddDate(0, 0, -days).UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	if len(clauses) == 0 {
		return "", nil
	}
	return " AND " + strings.Join(clauses, " AND "), args
}

func AddedDays(v string) (int, bool) {
	raw, ok := strings.CutSuffix(v, "d")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n > 0 && n <= 36500
}

const queueColumnsSQL = `q.program_id, p.platform, p.handle, p.name, q.kind, q.value, q.apex,
 q.score, ` + queueGateSQL + ` AS gate, q.reasons, q.factors, q.ready, q.artex_ready, q.computed_at`
const queueRankedColumnsSQL = `q.program_id, p.platform, p.handle, p.name, q.kind, q.value, q.apex,
 q.score, q.gate, q.reasons, q.factors, q.ready, q.artex_ready, q.computed_at`
const queueRankedFromSQL = ` FROM hunt_queue q INDEXED BY hunt_queue_best JOIN programs p ON p.id=q.program_id
 JOIN target_scores ts ON ts.program_id=q.program_id AND ts.kind=q.kind AND ts.value=q.value`
const queueRankedWhereSQL = ` WHERE q.gate='' AND ` + queueProgramLiveSQL + ` AND ` + queueTargetLiveSQL
const queueKindPrioritySQL = `CASE q.kind WHEN 'wildcard' THEN 0 WHEN 'cidr' THEN 1 WHEN 'android' THEN 2 WHEN 'ios' THEN 3 WHEN 'domain' THEN 4 WHEN 'ip' THEN 5 WHEN 'url' THEN 6 ELSE 7 END`

// HuntQueueTop chooses from the whole filtered relation, never an arbitrary
// multiple of the page size. A program with thousands of targets cannot hide
// the next program or create an empty page under a nonzero distinct count.
func (s *Store) HuntQueueTop(ctx context.Context, f QueueFilter, limit, offset int) ([]HuntQueueRow, time.Time, error) {
	now := s.Now()
	tx, err := s.db.R.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := queueTopFrom(ctx, tx, f, limit, offset, now)
	if err != nil {
		return nil, time.Time{}, err
	}
	coverage, coverageErr := queueCoverageFrom(ctx, tx)
	at, err := queueBuiltAtFrom(ctx, tx, coverage, coverageErr)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return nil, time.Time{}, err
	}
	return rows, at, nil
}

func queueTopFrom(ctx context.Context, reader queueReader, f QueueFilter, limit, offset int, now time.Time) ([]HuntQueueRow, error) {
	if limit <= 0 {
		limit = 20
	}
	offset = max(0, offset)
	where, args := f.whereAt(now)
	query := `SELECT ` + queueRankedColumnsSQL + queueRankedFromSQL + queueRankedWhereSQL + where
	query += ` ORDER BY q.score DESC, ` + queueKindPrioritySQL + `, q.kind, q.value, q.program_id`
	var rows []HuntQueueRow
	var err error
	if f.OnePerProgram {
		// Consume the complete filtered, globally ordered stream until enough
		// distinct programs have been seen. This is exact, unlike a fixed 8x
		// overfetch, and avoids sorting/materializing every row in a window CTE.
		rows, err = readQueueRowsFrom(ctx, reader, query, args, true, limit, offset)
	} else {
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
		rows, err = readQueueRowsFrom(ctx, reader, query, args, false, 0, 0)
	}
	if err != nil {
		return nil, err
	}

	return rows, nil
}

func (s *Store) HuntQueueCount(ctx context.Context, f QueueFilter) (int, time.Time, error) {
	where, args := f.whereAt(s.Now())
	counted := "COUNT(*)"
	if f.OnePerProgram {
		counted = "COUNT(DISTINCT q.program_id)"
	}
	var n int
	var at sql.NullString
	//nolint:gosec // all fragments are internal constants; user values are bound
	err := s.db.R.QueryRowContext(ctx, `SELECT `+counted+`, MAX(q.computed_at)`+queueRankedFromSQL+queueRankedWhereSQL+where, args...).Scan(&n, &at)
	if err != nil {
		return 0, time.Time{}, err
	}
	return n, parseTS(at.String), nil
}

func (s *Store) HuntQueueGated(ctx context.Context, f QueueFilter, limit int) ([]HuntQueueRow, error) {
	return queueGatedFrom(ctx, s.db.R, f, limit, s.Now())
}

func queueGatedFrom(ctx context.Context, reader queueReader, f QueueFilter, limit int, now time.Time) ([]HuntQueueRow, error) {
	if limit <= 0 {
		limit = 50
	}
	where, args := f.whereAt(now)
	args = append(args, limit)
	return readQueueRowsFrom(ctx, reader, `SELECT `+queueColumnsSQL+queueFromSQL+` WHERE (`+queueGateSQL+`) <> ''`+where+` ORDER BY gate, q.score DESC, `+queueKindPrioritySQL+`, q.kind, q.value, q.program_id LIMIT ?`, args, false, 0, 0)
}
func (s *Store) HuntQueueGatedCount(ctx context.Context, f QueueFilter) (int, error) {
	where, args := f.whereAt(s.Now())
	var n int
	//nolint:gosec // all fragments are internal constants; user values are bound
	err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*)`+queueFromSQL+` WHERE (`+queueGateSQL+`) <> ''`+where, args...).Scan(&n)
	return n, err
}
func (s *Store) HuntQueueGateCounts(ctx context.Context, f QueueFilter) (map[string]int, error) {
	where, args := f.whereAt(s.Now())
	//nolint:gosec // all fragments are internal constants; user values are bound
	rows, err := s.db.R.QueryContext(ctx, `SELECT `+queueGateSQL+` AS current_gate,COUNT(*)`+queueFromSQL+` WHERE (`+queueGateSQL+`) <> ''`+where+` GROUP BY current_gate ORDER BY COUNT(*) DESC, current_gate`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var gate string
		var n int
		if err := rows.Scan(&gate, &n); err != nil {
			return nil, err
		}
		out[gate] = n
	}
	return out, rows.Err()
}

type QueueGate struct {
	Gate  string
	Count int
}

func (s *Store) LatestScoreDay(ctx context.Context) (string, error) {
	var day string
	err := s.db.R.QueryRowContext(ctx, "SELECT COALESCE(MAX(day), '') FROM hunt_scores").Scan(&day)
	return day, err
}

// LatestScoreRun returns the latest day from hunt_scores and its model revision
// from ranking_snapshots (kind='huntscore'), or ("", "", nil) when empty.
func (s *Store) LatestScoreRun(ctx context.Context) (day, model string, err error) {
	err = s.db.R.QueryRowContext(ctx, `
		WITH latest AS (SELECT MAX(day) AS day FROM hunt_scores)
		SELECT COALESCE(l.day, ''), COALESCE(r.model, '')
		FROM latest l
		LEFT JOIN ranking_snapshots r ON r.kind = 'huntscore' AND r.day = l.day`).Scan(&day, &model)
	if err != nil {
		return "", "", err
	}
	return day, model, nil
}
func (s *Store) HuntQueueBuiltAt(ctx context.Context) (time.Time, error) {
	tx, err := s.db.R.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()
	coverage, coverageErr := queueCoverageFrom(ctx, tx)
	at, err := queueBuiltAtFrom(ctx, tx, coverage, coverageErr)
	if err != nil {
		return time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

func queueBuiltAtFrom(ctx context.Context, reader queueReader, coverage QueueCoverage, coverageErr error) (time.Time, error) {
	var at sql.NullString
	if err := reader.QueryRowContext(ctx, "SELECT MAX(computed_at) FROM hunt_queue").Scan(&at); err != nil {
		return time.Time{}, err
	}
	if at.Valid {
		return parseTS(at.String), nil
	}
	return coverage.ComputedAt, coverageErr
}

func readQueueRowsFrom(ctx context.Context, reader queueReader, query string, args []any, distinct bool, limit, offset int) ([]HuntQueueRow, error) {
	//nolint:gosec // query is assembled only from constant fragments above
	rows, err := reader.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]HuntQueueRow, 0)
	seen := map[int64]bool{}
	for rows.Next() {
		var r HuntQueueRow
		var reasons, factors, at string
		if err := rows.Scan(&r.ProgramID, &r.Platform, &r.Handle, &r.Name, &r.Kind, &r.Value, &r.Apex, &r.Score, &r.Gate, &reasons, &factors, &r.Ready, &r.ArtexReady, &at); err != nil {
			return nil, err
		}
		if distinct {
			if seen[r.ProgramID] {
				continue
			}
			seen[r.ProgramID] = true
			if offset > 0 {
				offset--
				continue
			}
		}
		if r.Gate != "" {
			r.Score = 0
			r.Reasons = []huntqueue.Reason{{Key: "gate " + r.Gate}}
		} else {
			_ = json.Unmarshal([]byte(factors), &r.Factors)
			if err := json.Unmarshal([]byte(reasons), &r.Reasons); err != nil || len(r.Reasons) == 0 || r.Reasons[0].Key == "" {
				var plain []string
				if json.Unmarshal([]byte(reasons), &plain) == nil {
					r.Reasons = nil
					for _, message := range plain {
						r.Reasons = append(r.Reasons, huntqueue.Reason{Key: message})
					}
				}
			}
		}
		r.ComputedAt = parseTS(at)
		out = append(out, r)
		if distinct && len(out) == limit {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read queue: %w", err)
	}
	return out, nil
}
