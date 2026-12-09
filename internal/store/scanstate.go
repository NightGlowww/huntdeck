package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// HandoffTask is one scanner task HuntDeck created, as the reconciler needs it:
// which task, and what was last read about it.
type HandoffTask struct {
	TaskID    string
	Targets   int
	State     string // queued, running, done, failed, unknown; '' when never read
	Status    int    // the scanner's own number, -1 when never read
	CheckedAt *time.Time
}

// HandoffTasks lists the tasks HuntDeck has created, newest first, with how
// many targets each holds and what the scanner last said about it.
func (s *Store) HandoffTasks(ctx context.Context, limit int) ([]HandoffTask, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT task_id, COUNT(*), MIN(state), MIN(status), MIN(checked_at)
		  FROM scan_handoffs
		 WHERE task_id <> ''
		 GROUP BY task_id
		 -- Never-read tasks first, then active queued/running tasks rotated by
		 -- oldest checked_at so paused tasks cannot starve them, then paused,
		 -- then terminal states newest first.
		 ORDER BY CASE WHEN MIN(state) = '' THEN 0
		               WHEN MIN(state) IN ('queued', 'running') THEN 1
		               WHEN MIN(state) IN ('done', 'failed', 'gone') THEN 3
		               ELSE 2 END,
		          CASE WHEN MIN(state) IN ('done', 'failed', 'gone') THEN ''
		               ELSE COALESCE(MIN(checked_at), '') END ASC,
		          MAX(created_at) DESC
		 LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("handoff tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []HandoffTask
	for rows.Next() {
		var t HandoffTask
		var checked *string
		if err := rows.Scan(&t.TaskID, &t.Targets, &t.State, &t.Status, &checked); err != nil {
			return nil, fmt.Errorf("handoff tasks: %w", err)
		}
		if checked != nil {
			if at, err := time.Parse(time.RFC3339, *checked); err == nil {
				t.CheckedAt = &at
			}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// HandoffTasksByID looks up stored state for the named scanner task ids.
func (s *Store) HandoffTasksByID(ctx context.Context, taskIDs []string) (map[string]HandoffTask, error) {
	out := map[string]HandoffTask{}
	if len(taskIDs) == 0 {
		return out, nil
	}
	placeholders := make([]string, len(taskIDs))
	args := make([]any, len(taskIDs))
	for i, id := range taskIDs {
		placeholders[i] = "?"
		args[i] = id
	}
	//nolint:gosec // placeholders are counted from taskIDs and every value is bound.
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT task_id, COUNT(*), MIN(state), MIN(status), MIN(checked_at)
		  FROM scan_handoffs
		 WHERE task_id IN (`+strings.Join(placeholders, ",")+`)
		 GROUP BY task_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("handoff tasks by id: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var t HandoffTask
		var checked *string
		if err := rows.Scan(&t.TaskID, &t.Targets, &t.State, &t.Status, &checked); err != nil {
			return nil, fmt.Errorf("handoff tasks by id: %w", err)
		}
		if checked != nil {
			if at, err := time.Parse(time.RFC3339, *checked); err == nil {
				t.CheckedAt = &at
			}
		}
		out[t.TaskID] = t
	}
	return out, rows.Err()
}

// SetHandoffState records what the scanner said about one task, for every
// target it carried.
func (s *Store) SetHandoffState(ctx context.Context, taskID, state string, status int, at time.Time) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.tx.ExecContext(ctx, `UPDATE scan_handoffs SET state = ?, status = ?, checked_at = ? WHERE task_id = ?`,
			state, status, at.UTC().Format(time.RFC3339), taskID)
		if err != nil {
			return fmt.Errorf("set handoff state: %w", err)
		}
		return nil
	})
}

// HandoffStates counts the targets by state, for the scan page and doctor.
func (s *Store) HandoffStates(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT state, COUNT(*) FROM scan_handoffs WHERE state <> 'skipped' GROUP BY state`)
	if err != nil {
		return nil, fmt.Errorf("handoff states: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, fmt.Errorf("handoff states: %w", err)
		}
		out[st] = n
	}
	return out, rows.Err()
}

// HandoffsWithoutTask counts the rows that carry no task id. They are excluded
// from HandoffTasks ("WHERE task_id <> ”"), so no pass can ever read them:
// a target recorded without a receipt stays "handed over, unread" for good.
func (s *Store) HandoffsWithoutTask(ctx context.Context) (int, error) {
	var n int
	if err := s.db.R.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_handoffs WHERE task_id = '' AND state <> 'skipped'`).Scan(&n); err != nil {
		return 0, fmt.Errorf("handoffs without a task: %w", err)
	}
	return n, nil
}

// QueuedTaskIDs returns distinct ScopeSentry task IDs currently marked as queued,
// oldest first, up to limit.
func (s *Store) QueuedTaskIDs(ctx context.Context, limit int) ([]string, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.R.QueryContext(ctx, `
		SELECT task_id
		  FROM scan_handoffs
		 WHERE task_id <> '' AND state = 'queued'
		 GROUP BY task_id
		 ORDER BY MIN(created_at) ASC, task_id ASC
		 LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("queued task ids: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("queued task ids: %w", err)
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// LastHandoffRead is the most recent time any task's state was read, so the page
// can say how fresh the column is instead of leaving it to guesswork.
func (s *Store) LastHandoffRead(ctx context.Context) (time.Time, bool, error) {
	var at *string
	if err := s.db.R.QueryRowContext(ctx, `SELECT MAX(checked_at) FROM scan_handoffs WHERE state <> 'skipped'`).Scan(&at); err != nil {
		return time.Time{}, false, fmt.Errorf("last handoff read: %w", err)
	}
	if at == nil || *at == "" {
		return time.Time{}, false, nil
	}
	t, err := time.Parse(time.RFC3339, *at)
	if err != nil {
		return time.Time{}, false, nil
	}
	return t, true, nil
}
