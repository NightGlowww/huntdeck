package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/testability"
)

// ScanConfig is what the handoff needs from the operator beyond the endpoint:
// which template and node to scan with, how many targets per task, and which
// kinds of target are worth scanning at all.
type ScanConfig struct {
	Enabled     bool
	TemplateID  string
	NodeName    string
	PerTask     int
	MaxQueue    int
	ScanProfile string
	Kinds       []string
}

// ScanConfigRow reads the single config row; a fresh install has none.
func (s *Store) ScanConfigRow(ctx context.Context) (ScanConfig, error) {
	var c ScanConfig
	var enabled int
	var kinds, at string
	err := s.db.R.QueryRowContext(ctx,
		`SELECT enabled, template_id, node_name, per_task, max_queue, scan_profile, kinds, updated_at FROM scan_config WHERE id = 1`).
		Scan(&enabled, &c.TemplateID, &c.NodeName, &c.PerTask, &c.MaxQueue, &c.ScanProfile, &kinds, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return ScanConfig{PerTask: 50}, nil
	}
	if err != nil {
		return c, err
	}
	c.Enabled = enabled == 1
	if kinds != "" {
		c.Kinds = strings.Split(kinds, ",")
	}
	return c, nil
}

// SaveScanConfig writes the single row.
func (s *Store) SaveScanConfig(ctx context.Context, c ScanConfig) error {
	enabled := 0
	if c.Enabled {
		enabled = 1
	}
	perTask := c.PerTask
	if perTask <= 0 {
		perTask = 50
	}
	maxQueue := c.MaxQueue
	if maxQueue < 0 {
		maxQueue = 0
	}
	profile := strings.TrimSpace(c.ScanProfile)
	_, err := s.db.W.ExecContext(ctx, `INSERT INTO scan_config
		(id, enabled, template_id, node_name, per_task, max_queue, scan_profile, kinds, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled,
		 template_id = excluded.template_id, node_name = excluded.node_name,
		 per_task = excluded.per_task, max_queue = excluded.max_queue,
		 scan_profile = excluded.scan_profile, kinds = excluded.kinds,
		 updated_at = excluded.updated_at`,
		enabled, c.TemplateID, c.NodeName, perTask, maxQueue, profile, strings.Join(c.Kinds, ","),
		s.Now().UTC().Format(time.RFC3339))
	return err
}

// ScanCandidate is one in-scope target that has not been handed to a scanner.
type ScanCandidate struct {
	Target   string
	Platform string
	Handle   string // the program it belongs to: a task must not mix programs
	Name     string // what a person calls it: Intigriti handles are UUIDs
	// Host is what the queue ranks: a URL entry's identifier is the whole URL,
	// so "community.personio.com" in the queue is this entry's host.
	Host string
	Kind string
}

// ScanBacklog lists the same targets oldest first. The handoff used to take the
// newest eight, so a backlog of older targets never drained while new scope kept
// arriving: the same program was scanned repeatedly and the rest never.
func (s *Store) ScanBacklog(ctx context.Context, kinds []string, limit int) ([]ScanCandidate, error) {
	return s.scanCandidates(ctx, kinds, limit, true, ScanSelection{})
}

// ScanCandidates lists in-scope targets that no scan has covered yet, newest
// first, limited to the kinds the operator chose. A target that was handed off
// before is skipped, so a re-poll does not queue the same scan again.
func (s *Store) ScanCandidates(ctx context.Context, kinds []string, limit int) ([]ScanCandidate, error) {
	return s.scanCandidates(ctx, kinds, limit, false, ScanSelection{})
}

// ScanSelectedCandidates applies project and target selection before LIMIT,
// then uses the same FIFO order and eligibility checks as the handoff. A host
// may identify a URL/wildcard scope entry; the preview shows those actual entries.
func (s *Store) ScanSelectedCandidates(ctx context.Context, kinds []string, limit int, selection ScanSelection) ([]ScanCandidate, error) {
	return s.scanCandidates(ctx, kinds, limit, true, selection)
}

func (s *Store) scanCandidates(ctx context.Context, kinds []string, limit int, oldestFirst bool, selection ScanSelection) ([]ScanCandidate, error) {
	if err := selection.Validate(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 50
	}
	var args []any
	prefix, conditions := "", ""
	if len(selection.Targets) > 0 {
		values := make([]string, 0, len(selection.Targets))
		for _, target := range selection.Targets {
			values = append(values, "(?)")
			args = append(args, target)
		}
		prefix = "WITH selected(value) AS (VALUES " + strings.Join(values, ",") + ") "
		conditions += " AND (e.identifier IN (SELECT value FROM selected)"
		if !selection.ExactTargets {
			conditions += ` OR EXISTS (SELECT 1 FROM scope_targets selected_target
				WHERE selected_target.scope_entry_id = e.id AND
				(selected_target.value IN (SELECT value FROM selected) OR selected_target.host IN (SELECT value FROM selected)))`
		}
		conditions += ")"
	}
	if selection.Program != "" {
		platform, handle, _ := strings.Cut(selection.Program, "/")
		conditions += " AND p.platform = ? AND p.handle = ?"
		args = append(args, platform, handle)
	}
	if len(kinds) > 0 {
		conditions += " AND lower(e.asset_type) IN (" + placeholders(len(kinds)) + ")"
		for _, kind := range kinds {
			args = append(args, strings.ToLower(strings.TrimSpace(kind)))
		}
	}
	order := "e.id DESC"
	if oldestFirst {
		order = "e.id"
	}
	//nolint:gosec // only constant clauses and placeholder counts vary; every value is bound
	rows, err := s.db.R.QueryContext(ctx, prefix+`
SELECT e.identifier, p.platform, p.handle, p.name, lower(e.asset_type),
	       COALESCE((SELECT t.host FROM scope_targets t WHERE t.scope_entry_id = e.id ORDER BY t.id LIMIT 1), ''),
	       p.policy, p.profile
  FROM scope_entries e
  JOIN programs p ON p.id = e.program_id
  LEFT JOIN scan_handoffs h ON h.target = e.identifier
 WHERE e.in_scope = 1 AND e.removed_at IS NULL AND h.target IS NULL
   AND p.state = 'open' AND p.removed_at IS NULL AND p.ignored = 0
   AND COALESCE(p.invite_pending, 0) = 0 AND p.scope_unavailable_at IS NULL
   AND COALESCE(p.test_no_automation, 0) = 0`+conditions+`
 ORDER BY `+order, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ScanCandidate
	for rows.Next() {
		var c ScanCandidate
		var policy, profile string
		if err := rows.Scan(&c.Target, &c.Platform, &c.Handle, &c.Name, &c.Kind, &c.Host, &policy, &profile); err != nil {
			return nil, err
		}
		assess := testability.Assess(testability.ProgramInput{PolicyText: programPolicyText(policy, profile)})
		if assess.AuthTestingBanned || assess.AIAgentsBanned || assess.PolicyNoAutomation {
			continue
		}
		out = append(out, c)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

// MarkHandedOff records that a target went to a scanner, with the task id as
// the receipt.
func (s *Store) MarkHandedOff(ctx context.Context, items []ScanCandidate, taskID string) error {
	return s.MarkHandedOffWithProject(ctx, items, taskID, "", "")
}

// MarkHandedOffWithProject records that targets went to a scanner along with
// the ScopeSentry project ID/name they were bound to.
func (s *Store) MarkHandedOffWithProject(ctx context.Context, items []ScanCandidate, taskID, projectID, projectName string) error {
	if len(items) == 0 {
		return nil
	}
	now := s.Now().UTC().Format(time.RFC3339)
	projectID = strings.TrimSpace(projectID)
	projectName = strings.TrimSpace(projectName)
	return s.Write(ctx, func(tx *Tx) error {
		for _, c := range items {
			if _, err := tx.tx.ExecContext(ctx, `INSERT INTO scan_handoffs
				(target, platform, kind, task_id, created_at, state, status, checked_at, project_id, project_name)
				VALUES (?, ?, ?, ?, ?, '', -1, NULL, ?, ?)
				ON CONFLICT (target) DO UPDATE SET
					task_id = excluded.task_id,
					created_at = excluded.created_at,
					state = '',
					status = -1,
					checked_at = NULL,
					project_id = excluded.project_id,
					project_name = excluded.project_name`,
				c.Target, c.Platform, c.Kind, taskID, now, projectID, projectName); err != nil {
				return err
			}
		}
		return nil
	})
}

// DismissHandoffs marks waiting targets as skipped locally so they leave the
// backlog without creating tasks on ScopeSentry or altering handed-off counts.
func (s *Store) DismissHandoffs(ctx context.Context, items []ScanCandidate) (int, error) {
	if len(items) == 0 {
		return 0, nil
	}
	now := s.Now().UTC().Format(time.RFC3339)
	var inserted int64
	err := s.Write(ctx, func(tx *Tx) error {
		for _, c := range items {
			if strings.TrimSpace(c.Target) == "" {
				continue
			}
			res, err := tx.tx.ExecContext(ctx, `INSERT INTO scan_handoffs
				(target, platform, kind, task_id, created_at, state, status, checked_at, project_id, project_name)
				VALUES (?, ?, ?, '', ?, 'skipped', -2, ?, '', '')
				ON CONFLICT (target) DO NOTHING`,
				c.Target, c.Platform, c.Kind, now, now)
			if err != nil {
				return fmt.Errorf("dismiss handoffs: %w", err)
			}
			n, _ := res.RowsAffected()
			inserted += n
		}
		return nil
	})
	return int(inserted), err
}

// SkippedHandoffCount returns how many waiting targets were dismissed locally.
func (s *Store) SkippedHandoffCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_handoffs WHERE state = 'skipped'`).Scan(&n); err != nil {
		return 0, fmt.Errorf("skipped handoffs count: %w", err)
	}
	return n, nil
}

// ClearSkippedHandoffs removes locally skipped markers so dismissed targets can
// re-enter the waiting queue.
func (s *Store) ClearSkippedHandoffs(ctx context.Context) (int, error) {
	var n int64
	err := s.Write(ctx, func(tx *Tx) error {
		res, err := tx.tx.ExecContext(ctx, `DELETE FROM scan_handoffs WHERE state = 'skipped'`)
		if err != nil {
			return fmt.Errorf("clear skipped handoffs: %w", err)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return int(n), err
}

// ProgramScopeTargets returns live in-scope and out-of-scope identifiers for a
// program so a newly created ScopeSentry project gets full program scope and
// scan tasks inherit out-of-scope ignore rules.
func (s *Store) ProgramScopeTargets(ctx context.Context, platform, handle string, limit int) (inScope []string, outOfScope []string, err error) {
	if limit <= 0 {
		limit = 500
	}
	outLimit := limit
	if outLimit > 200 {
		outLimit = 200
	}
	inRows, err := s.db.R.QueryContext(ctx, `
		SELECT e.identifier
		  FROM scope_entries e
		  JOIN programs p ON p.id = e.program_id
		 WHERE p.platform = ? AND p.handle = ? AND p.removed_at IS NULL
		   AND e.removed_at IS NULL AND e.in_scope = 1
		   AND lower(e.asset_type) IN ('wildcard', 'domain', 'url', 'ip', 'cidr')
		 ORDER BY e.id
		 LIMIT ?`, platform, handle, limit)
	if err != nil {
		return nil, nil, fmt.Errorf("program in-scope targets: %w", err)
	}
	defer func() { _ = inRows.Close() }()
	inSeen := map[string]bool{}
	for inRows.Next() {
		var ident string
		if err := inRows.Scan(&ident); err != nil {
			return nil, nil, fmt.Errorf("program in-scope targets: %w", err)
		}
		ident = strings.TrimSpace(ident)
		if ident != "" && !inSeen[ident] {
			inSeen[ident] = true
			inScope = append(inScope, ident)
		}
	}
	if err := inRows.Err(); err != nil {
		return nil, nil, fmt.Errorf("program in-scope targets: %w", err)
	}

	outRows, err := s.db.R.QueryContext(ctx, `
		SELECT e.identifier
		  FROM scope_entries e
		  JOIN programs p ON p.id = e.program_id
		 WHERE p.platform = ? AND p.handle = ? AND p.removed_at IS NULL
		   AND e.removed_at IS NULL AND e.in_scope = 0
		 ORDER BY e.id
		 LIMIT ?`, platform, handle, outLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("program out-of-scope targets: %w", err)
	}
	defer func() { _ = outRows.Close() }()
	outSeen := map[string]bool{}
	for outRows.Next() {
		var ident string
		if err := outRows.Scan(&ident); err != nil {
			return nil, nil, fmt.Errorf("program out-of-scope targets: %w", err)
		}
		ident = strings.TrimSpace(ident)
		if ident != "" && !outSeen[ident] {
			outSeen[ident] = true
			outOfScope = append(outOfScope, ident)
		}
	}
	return inScope, outOfScope, outRows.Err()
}

// ScanHandoffCount is how many targets have been handed off, and when the last
// one went.
func (s *Store) ScanHandoffCount(ctx context.Context) (int, time.Time, error) {
	var n int
	var at sql.NullString
	err := s.db.R.QueryRowContext(ctx,
		`SELECT COUNT(*), MAX(created_at) FROM scan_handoffs WHERE state <> 'skipped'`).Scan(&n, &at)
	if err != nil {
		return 0, time.Time{}, err
	}
	var last time.Time
	if at.Valid {
		last, _ = time.Parse(time.RFC3339, at.String)
	}
	return n, last, nil
}

// ProgramScanHandoffCount is how many of a program's current in-scope targets
// have been handed to a scanner (skipped ones, dismissed by the user, do not
// count): the program page says "scanned" from it without calling the scanner.
func (s *Store) ProgramScanHandoffCount(ctx context.Context, programID int64) (int, error) {
	var n int
	err := s.db.R.QueryRowContext(ctx, `
SELECT COUNT(DISTINCT e.identifier)
  FROM scope_entries e
  JOIN scan_handoffs h ON h.target = e.identifier
 WHERE e.program_id = ? AND e.in_scope = 1 AND e.removed_at IS NULL
   AND h.state != 'skipped'`, programID).Scan(&n)
	return n, err
}

// ClearHandoffs forgets that targets were handed off, so they become candidates
// again. With names set it clears only the targets whose task matches one of
// them; without it clears everything. Returns how many rows went.
func (s *Store) ClearHandoffs(ctx context.Context, taskIDs []string) (int, error) {
	var n int64
	err := s.Write(ctx, func(tx *Tx) error {
		var res sql.Result
		var err error
		if len(taskIDs) == 0 {
			res, err = tx.tx.ExecContext(ctx, `DELETE FROM scan_handoffs`)
		} else {
			placeholders := make([]string, len(taskIDs))
			args := make([]any, len(taskIDs))
			for i, id := range taskIDs {
				placeholders[i] = "?"
				args[i] = id
			}
			//nolint:gosec // the placeholders are counted above; every value is bound
			res, err = tx.tx.ExecContext(ctx, `DELETE FROM scan_handoffs WHERE task_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
		}
		if err != nil {
			return fmt.Errorf("clear handoffs: %w", err)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return int(n), err
}

// RecentHandoffs is one task in RecentHandoffsFiltered without a state filter.
func (s *Store) RecentHandoffs(ctx context.Context, limit int) (map[string]HandoffBatch, []string, error) {
	return s.RecentHandoffsFiltered(ctx, "", limit)
}

// RecentHandoffsFiltered returns up to limit distinct tasks ordered newest first,
// optionally filtered by reconciled state ("queued", "running", "paused", "failed",
// "done", "gone", or "unread" for state = ”).
func (s *Store) RecentHandoffsFiltered(ctx context.Context, state string, limit int) (map[string]HandoffBatch, []string, error) {
	if limit <= 0 {
		limit = 10
	}
	where := "WHERE task_id <> ''"
	var args []any
	switch strings.TrimSpace(state) {
	case "":
	case "unread":
		where += " AND state = ''"
	default:
		where += " AND state = ?"
		args = append(args, strings.TrimSpace(state))
	}
	args = append(args, limit)
	//nolint:gosec // where adds only constant SQL predicates and bound args.
	idRows, err := s.db.R.QueryContext(ctx, `
		SELECT task_id, MIN(platform), MAX(created_at), MIN(project_id), MIN(project_name)
		  FROM scan_handoffs
		 `+where+`
		 GROUP BY task_id
		 ORDER BY MAX(created_at) DESC, task_id DESC
		 LIMIT ?`, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("recent handoffs: %w", err)
	}
	defer func() { _ = idRows.Close() }()
	byTask := map[string]HandoffBatch{}
	var order []string
	for idRows.Next() {
		var task, plat, at, pid, pname string
		if err := idRows.Scan(&task, &plat, &at, &pid, &pname); err != nil {
			return nil, nil, fmt.Errorf("recent handoffs: %w", err)
		}
		order = append(order, task)
		byTask[task] = HandoffBatch{TaskID: task, Platform: plat, At: at, ProjectID: pid, ProjectName: pname}
	}
	if err := idRows.Err(); err != nil {
		return nil, nil, fmt.Errorf("recent handoffs: %w", err)
	}
	if len(order) == 0 {
		return byTask, order, nil
	}

	placeholders := make([]string, len(order))
	tArgs := make([]any, len(order))
	for i, id := range order {
		placeholders[i] = "?"
		tArgs[i] = id
	}
	//nolint:gosec // placeholders are counted from order and every value is bound.
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT task_id, target
		  FROM scan_handoffs
		 WHERE task_id IN (`+strings.Join(placeholders, ",")+`)
		 ORDER BY created_at DESC, target`, tArgs...)
	if err != nil {
		return nil, nil, fmt.Errorf("recent handoffs targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var task, target string
		if err := rows.Scan(&task, &target); err != nil {
			return nil, nil, fmt.Errorf("recent handoffs targets: %w", err)
		}
		b := byTask[task]
		b.Targets = append(b.Targets, target)
		byTask[task] = b
	}
	return byTask, order, rows.Err()
}

// HandoffBatch is one task in RecentHandoffs.
type HandoffBatch struct {
	TaskID      string
	Platform    string
	ProjectID   string
	ProjectName string
	Targets     []string
	At          string // RFC 3339, as stored
}
