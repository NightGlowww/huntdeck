package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

// ScopeSnapshot is a single program's local record for reviewing an existing
// inventory. Both sides and the check time must come from the same DB snapshot.
type ScopeSnapshot struct {
	CheckedAt  *time.Time
	RemovedAt  *time.Time
	Blocked    string
	live, past BulkRules
	revoked    map[scope.Rule]*time.Time
}

// ScopeForValidation indexes one project's entries once, regardless of how many
// inputs it receives. Some platform archives have no scope_targets rows. Derive
// their rules from the original identifier, just like the single-host history.
func (s *Store) ScopeForValidation(ctx context.Context, key ProgramKey) (*ScopeSnapshot, error) {
	rows, err := s.db.R.QueryContext(ctx, `
		WITH revocations AS (
			SELECT c.scope_entry_id, MAX(c.occurred_at) AS at
			FROM changes c
			WHERE c.program_id = (SELECT id FROM programs WHERE platform = ?1 AND handle = ?2)
				AND c.kind = 'scope_updated' AND c.field = 'in_scope' AND c.old_value = 'true' AND c.new_value = 'false'
			GROUP BY c.scope_entry_id
		)
		SELECT p.id, p.state, p.invite_pending, p.req_terms AND p.terms_accepted IS NOT 1,
			p.removed_at, p.scope_checked_at, p.scope_unavailable_at IS NOT NULL,p.scope_failed_at IS NOT NULL,
			e.asset_type, e.identifier, e.in_scope, e.removed_at, r.at
		FROM programs p LEFT JOIN scope_entries e ON e.program_id = p.id
		LEFT JOIN revocations r ON r.scope_entry_id = e.id
		WHERE p.platform = ?1 AND p.handle = ?2 ORDER BY e.id`, key.Platform, key.Handle)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var snapshot *ScopeSnapshot
	for rows.Next() {
		var id int64
		var state string
		var invite, terms, unavailable, failed bool
		var removed, checked, kind, identifier, gone, revoked sql.NullString
		var in sql.NullBool
		if err := rows.Scan(&id, &state, &invite, &terms, &removed, &checked, &unavailable, &failed, &kind, &identifier, &in, &gone, &revoked); err != nil {
			return nil, err
		}
		if snapshot == nil {
			snapshot = &ScopeSnapshot{CheckedAt: parseTSPtr(checked), RemovedAt: parseTSPtr(removed),
				live: BulkRules{byHost: map[string][]scope.Rule{}}, past: BulkRules{byHost: map[string][]scope.Rule{}},
				revoked: map[scope.Rule]*time.Time{}}
			switch {
			case removed.Valid:
				snapshot.Blocked = "program_removed"
			case state != platform.StateOpen:
				snapshot.Blocked = "not_open"
			case invite:
				snapshot.Blocked = "pending_invite"
			case terms:
				snapshot.Blocked = "terms_pending"
			case unavailable:
				snapshot.Blocked = "unavailable"
			case failed:
				snapshot.Blocked = "sync_failed"
			case !checked.Valid || snapshot.CheckedAt.IsZero():
				snapshot.Blocked = "unchecked"
			}
		}
		// Removing an exclusion does not withdraw a grant.
		if !in.Valid || (gone.Valid && !in.Bool) {
			continue
		}
		for _, t := range scope.Targets(kind.String, identifier.String) {
			r := scope.Rule{ProgramID: id, InScope: in.Bool, Target: t}
			idx := &snapshot.live
			if gone.Valid {
				idx = &snapshot.past
			}
			idx.addRule(r)
			if gone.Valid || (!in.Bool && revoked.Valid) {
				at := parseTSPtr(revoked)
				if gone.Valid {
					at = parseTSPtr(gone)
				}
				if old := snapshot.revoked[r]; old == nil || at.After(*old) {
					snapshot.revoked[r] = at
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if snapshot == nil {
		return nil, ErrNotFound
	}
	return snapshot, nil
}

// Review returns the controlling rule and any revocation time. A live rule
// wins over its archived copy. A narrower withdrawn grant under a surviving
// wildcard needs review instead of silently falling back to the wildcard.
func (s *ScopeSnapshot) Review(input string) (status, via string, removedAt *time.Time) {
	current := scope.Match(s.live.For(input), input)
	if len(current) > 0 && !current[0].InScope {
		r := current[0].Rule
		at := s.revoked[r]
		if at == nil {
			// Platforms without stable IDs may replace a grant and an
			// exclusion in the same poll, under two different keys.
			r.InScope = true
			at = s.revoked[r]
		}
		return "excluded", r.Target.Value, at
	}
	past := scope.Match(s.past.For(input), input)
	if len(past) > 0 {
		withdrawn := past[0].Rule
		if len(current) == 0 {
			return "removed", withdrawn.Target.Value, s.revoked[withdrawn]
		}
		live := current[0].Rule
		if live != withdrawn && scope.Match([]scope.Rule{live, withdrawn}, input)[0].Rule == withdrawn {
			return "review", withdrawn.Target.Value, s.revoked[withdrawn]
		}
	}
	if s.RemovedAt != nil {
		if len(current) > 0 {
			return "program_removed", current[0].Rule.Target.Value, s.RemovedAt
		}
		return "program_removed", "", nil
	}
	if len(current) == 0 {
		if s.Blocked != "" {
			return s.Blocked, "", nil
		}
		return "unknown", "", nil
	}
	via = current[0].Rule.Target.Value
	if s.Blocked != "" {
		return s.Blocked, via, nil
	}
	return "in_scope", via, nil
}
