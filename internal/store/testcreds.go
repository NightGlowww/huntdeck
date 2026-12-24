package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Test credentials (see migrations 0060 and 0061): the accounts programs
// hand out for scope entries (or whole programs), one row per entry.
// Sealed is opaque here: the values are encrypted before they reach the
// store and opened after they leave.

// TestCredentialRow is one scope entry's test credentials.
type TestCredentialRow struct {
	ScopeID, Scope        string
	Offered, Held         bool
	Revoked               bool
	CredentialID          string
	Sealed                string // the set's values and notes, sealed; "" when none is held
	Inquiry, Instructions string
	ClaimedAt             *time.Time
	FirstSeenAt           time.Time
	FetchedAt             time.Time
	ChangedAt, GoneAt     *time.Time

	Available   *int // sets left to claim; nil when the platform doesn't say
	TopUp       bool
	InquiryID   string
	Requestable bool
	Asked       bool
	AskedAt     *time.Time
	AskedWith   string // what HuntDeck sent when it asked
	Action      string // the last thing HuntDeck did about the entry
	ActionAt    *time.Time
	ActionNote  string
	// Tries counts the claims in a row that got no set, since TriesSince;
	// GaveUpAt is when HuntDeck stopped trying on its own.
	Tries      int
	TriesSince *time.Time
	GaveUpAt   *time.Time
}

// TestCredentialRead is when a program's test credentials were last read
// from the platform, and the error if that read failed.
type TestCredentialRead struct {
	FetchedAt *time.Time
	Error     string
}

//nolint:gosec // G101: column names, not a credential
const testCredentialCols = `scope_id, scope, offered, held, revoked, credential_id, COALESCE(sealed, ''),
	inquiry, instructions, claimed_at, first_seen_at, fetched_at, changed_at, gone_at,
	available, top_up, inquiry_id, requestable, asked, asked_at, asked_with, action, action_at, action_note,
	tries, tries_since, gave_up_at`

// TestCredentials returns a program's stored test credentials, by scope
// entry, and its last read.
func (s *Store) TestCredentials(ctx context.Context, programID int64) ([]TestCredentialRow, TestCredentialRead, error) {
	var read TestCredentialRead
	var fetched sql.NullString
	err := s.db.R.QueryRowContext(ctx, `SELECT fetched_at, error FROM test_credential_reads WHERE program_id = ?`, programID).Scan(&fetched, &read.Error)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, read, fmt.Errorf("test credentials: last read: %w", err)
	}
	read.FetchedAt = parseTSPtr(fetched)
	rows, err := s.db.R.QueryContext(ctx, `SELECT `+testCredentialCols+` FROM test_credentials WHERE program_id = ? ORDER BY scope, scope_id`, programID)
	if err != nil {
		return nil, read, fmt.Errorf("test credentials: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []TestCredentialRow
	for rows.Next() {
		var r TestCredentialRow
		var claimed, changed, gone, askedAt, actionAt, triesSince, gaveUp sql.NullString
		var available sql.NullInt64
		var first, at string
		if err := rows.Scan(&r.ScopeID, &r.Scope, &r.Offered, &r.Held, &r.Revoked, &r.CredentialID, &r.Sealed,
			&r.Inquiry, &r.Instructions, &claimed, &first, &at, &changed, &gone,
			&available, &r.TopUp, &r.InquiryID, &r.Requestable, &r.Asked, &askedAt, &r.AskedWith, &r.Action, &actionAt, &r.ActionNote,
			&r.Tries, &triesSince, &gaveUp); err != nil {
			return nil, read, err
		}
		r.ClaimedAt, r.ChangedAt, r.GoneAt = parseTSPtr(claimed), parseTSPtr(changed), parseTSPtr(gone)
		r.AskedAt, r.ActionAt = parseTSPtr(askedAt), parseTSPtr(actionAt)
		r.TriesSince, r.GaveUpAt = parseTSPtr(triesSince), parseTSPtr(gaveUp)
		r.FirstSeenAt, r.FetchedAt = parseTS(first), parseTS(at)
		if available.Valid {
			n := int(available.Int64)
			r.Available = &n
		}
		out = append(out, r)
	}
	return out, read, rows.Err()
}

// SaveTestCredentials records a complete read of a program's test
// credentials: each row as given (by scope entry; rows not given are left
// as they were), and the read itself, in one transaction.
func (s *Store) SaveTestCredentials(ctx context.Context, programID int64, rows []TestCredentialRow, at time.Time) error {
	return s.Write(ctx, func(t *Tx) error {
		for _, r := range rows {
			var sealed, available any
			if r.Sealed != "" {
				sealed = r.Sealed
			}
			if r.Available != nil {
				available = *r.Available
			}
			first := r.FirstSeenAt
			if first.IsZero() {
				first = at
			}
			if _, err := t.tx.ExecContext(ctx, `INSERT INTO test_credentials (program_id, scope_id, scope, offered, held, revoked,
				credential_id, sealed, inquiry, instructions, claimed_at, first_seen_at, fetched_at, changed_at, gone_at,
				available, top_up, inquiry_id, requestable, asked, asked_at, asked_with, action, action_at, action_note,
				tries, tries_since, gave_up_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (program_id, scope_id) DO UPDATE SET scope = excluded.scope, offered = excluded.offered,
					held = excluded.held, revoked = excluded.revoked, credential_id = excluded.credential_id,
					sealed = excluded.sealed, inquiry = excluded.inquiry, instructions = excluded.instructions,
					claimed_at = excluded.claimed_at, fetched_at = excluded.fetched_at,
					changed_at = excluded.changed_at, gone_at = excluded.gone_at, available = excluded.available,
					top_up = excluded.top_up, inquiry_id = excluded.inquiry_id, requestable = excluded.requestable,
					asked = excluded.asked, asked_at = excluded.asked_at, asked_with = excluded.asked_with,
					action = excluded.action, action_at = excluded.action_at, action_note = excluded.action_note,
					tries = excluded.tries, tries_since = excluded.tries_since, gave_up_at = excluded.gave_up_at`,
				programID, r.ScopeID, r.Scope, r.Offered, r.Held, r.Revoked, r.CredentialID, sealed, r.Inquiry, r.Instructions,
				tsPtr(r.ClaimedAt), ts(first), ts(at), tsPtr(r.ChangedAt), tsPtr(r.GoneAt),
				available, r.TopUp, r.InquiryID, r.Requestable, r.Asked, tsPtr(r.AskedAt), r.AskedWith, r.Action, tsPtr(r.ActionAt), r.ActionNote,
				r.Tries, tsPtr(r.TriesSince), tsPtr(r.GaveUpAt)); err != nil {
				return fmt.Errorf("save test credentials: %w", err)
			}
		}
		return t.markTestCredentialRead(ctx, programID, at, "")
	})
}

// TestCredentialReadFailed records that reading a program's test
// credentials failed, and why (errMsg carries no credential values).
func (s *Store) TestCredentialReadFailed(ctx context.Context, programID int64, at time.Time, errMsg string) error {
	return s.Write(ctx, func(t *Tx) error { return t.markTestCredentialRead(ctx, programID, at, errMsg) })
}

func (t *Tx) markTestCredentialRead(ctx context.Context, programID int64, at time.Time, errMsg string) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO test_credential_reads (program_id, fetched_at, error) VALUES (?, ?, ?)
		ON CONFLICT (program_id) DO UPDATE SET fetched_at = excluded.fetched_at, error = excluded.error`, programID, ts(at), errMsg)
	if err != nil {
		return fmt.Errorf("test credentials: record read: %w", err)
	}
	return nil
}

// TestCredentialProgram is a program the daily pass looks at for test
// credentials.
type TestCredentialProgram struct {
	Handle    string
	FetchedAt *time.Time // its last read
	// ActiveAt is when something last happened to its test credentials:
	// an entry seen first, its set changed, gone or claimed, HuntDeck
	// asked (answered, requested), or began a run of claims that got no
	// set; nil if nothing ever did.
	ActiveAt *time.Time
}

// TestCredentialCandidates are the platform's programs whose test
// credentials the daily pass reads (and asks for, by its rules): open,
// not removed or ignored, and either known to hand some out (the program's
// stats list entries, or HuntDeck holds rows for it) or, per platform,
// worth asking (any: every such program; private: those the user is in,
// private ones; bounty: those offering bounties).
func (s *Store) TestCredentialCandidates(ctx context.Context, platformName, which string) ([]TestCredentialProgram, error) {
	cond := "0"
	switch which {
	case "any":
		cond = "1"
	case "private":
		cond = "p.private = 1"
	case "bounty":
		cond = "p.offers_bounty = 1"
	}
	//nolint:gosec // cond is one of the constants above
	rows, err := s.db.R.QueryContext(ctx, `SELECT p.handle, r.fetched_at,
			(SELECT MAX(MAX(t.first_seen_at, COALESCE(t.changed_at, ''), COALESCE(t.gone_at, ''), COALESCE(t.claimed_at, ''),
				COALESCE(t.asked_at, ''), COALESCE(t.tries_since, ''))) FROM test_credentials t WHERE t.program_id = p.id)
		FROM programs p
		LEFT JOIN test_credential_reads r ON r.program_id = p.id
		WHERE p.platform = ? AND p.removed_at IS NULL AND p.state = 'open' AND p.ignored = 0 AND (`+cond+`
			OR COALESCE(json_array_length(p.profile, '$.credential_scopes'), 0) > 0
			OR EXISTS (SELECT 1 FROM test_credentials t WHERE t.program_id = p.id))
		ORDER BY r.fetched_at IS NOT NULL, r.fetched_at, p.handle`, platformName)
	if err != nil {
		return nil, fmt.Errorf("test credential candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []TestCredentialProgram
	for rows.Next() {
		var p TestCredentialProgram
		var at, active sql.NullString
		if err := rows.Scan(&p.Handle, &at, &active); err != nil {
			return nil, err
		}
		p.FetchedAt, p.ActiveAt = parseTSPtr(at), parseTSPtr(active)
		out = append(out, p)
	}
	return out, rows.Err()
}

// HeldTestCredentialProgram summarizes a non-removed program that currently
// holds at least one sealed test credential set.
type HeldTestCredentialProgram struct {
	ProgramID int64
	Platform  string
	Handle    string
	Name      string
	URL       string
	HeldCount int
}

// HeldTestCredentialPrograms returns non-removed programs that have at least
// one test_credentials row where held = 1 and sealed is non-empty, ordered by
// platform and handle.
func (s *Store) HeldTestCredentialPrograms(ctx context.Context) ([]HeldTestCredentialProgram, error) {
	rows, err := s.db.R.QueryContext(ctx, `SELECT p.id, p.platform, p.handle, p.name, p.url, COUNT(*)
		FROM programs p
		JOIN test_credentials t ON t.program_id = p.id
		WHERE p.removed_at IS NULL AND t.held = 1 AND COALESCE(t.sealed, '') != ''
		GROUP BY p.id, p.platform, p.handle, p.name, p.url
		ORDER BY p.platform, p.handle`)
	if err != nil {
		return nil, fmt.Errorf("held test credential programs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []HeldTestCredentialProgram
	for rows.Next() {
		var p HeldTestCredentialProgram
		if err := rows.Scan(&p.ProgramID, &p.Platform, &p.Handle, &p.Name, &p.URL, &p.HeldCount); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
