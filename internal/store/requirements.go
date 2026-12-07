package store

import (
	"context"
	"fmt"

	"github.com/mdpsec/huntdeck/internal/platform"
)

const autoAcceptTermsPrefix = "auto_accept_terms."

// AutoAcceptTermsEnabled reports whether automatic rules-of-engagement
// acceptance is enabled for platformName (default false).
func (s *Store) AutoAcceptTermsEnabled(ctx context.Context, platformName string) (bool, error) {
	key := autoAcceptTermsPrefix + platformName
	m, err := s.Settings(ctx, key)
	if err != nil {
		return false, err
	}
	return m[key] == "1", nil
}

// SetAutoAcceptTermsEnabled persists whether automatic rules-of-engagement
// acceptance is enabled for platformName.
func (s *Store) SetAutoAcceptTermsEnabled(ctx context.Context, platformName string, on bool) error {
	val := "0"
	if on {
		val = "1"
	}
	return s.Write(ctx, func(tx *Tx) error { return tx.PutSetting(ctx, autoAcceptTermsPrefix+platformName, val) })
}

// PendingTerms lists handles of live, accessible, non-ignored programs on
// platformName whose rules of engagement require acceptance and are not yet accepted.
func (s *Store) PendingTerms(ctx context.Context, platformName string) ([]string, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT handle FROM programs
		WHERE platform = ? AND req_terms = 1 AND terms_accepted = 0
		  AND removed_at IS NULL AND ignored = 0 AND state <> 'closed'
		  AND scope_unavailable_at IS NULL
		ORDER BY handle`, platformName)
	if err != nil {
		return nil, fmt.Errorf("pending terms: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// SetRequirements records what a program requires of hackers.
func (t *Tx) SetRequirements(ctx context.Context, programID int64, r platform.Requirements) error {
	_, err := t.tx.ExecContext(ctx, `
		UPDATE programs SET req_known = 1, req_min_signal = ?, req_id_verified = ?, req_cleared = ?, req_application = ?,
			req_eea = ?, req_two_factor = ?, req_terms = ?, terms_accepted = COALESCE(?, terms_accepted)
		WHERE id = ?`, r.MinSignal, b2i(r.IDVerified), b2i(r.Cleared), b2i(r.Application), b2i(r.EEA), b2i(r.TwoFactor), b2i(r.Terms), boolPtr(r.TermsAccepted), programID)
	return err
}

// ProgramRequirements is what a program requires of hackers, as stored.
type ProgramRequirements struct {
	Known bool // false until a listing or stats fetch has said
	platform.Requirements
}

// None reports whether the program is known to accept anyone's reports.
// Two-factor auth and terms don't count: anyone can turn on or accept them.
func (r ProgramRequirements) None() bool {
	return r.Known && r.MinSignal == nil && !r.IDVerified && !r.Cleared && !r.Application && !r.EEA
}

const requirementColumns = `p.req_known, p.req_min_signal, p.req_id_verified, p.req_cleared, p.req_application, p.req_eea, p.req_two_factor, p.req_terms, p.terms_accepted`

func (r *ProgramRequirements) scanTargets() []any {
	return []any{&r.Known, &r.MinSignal, &r.IDVerified, &r.Cleared, &r.Application, &r.EEA, &r.TwoFactor, &r.Terms, &r.TermsAccepted}
}
