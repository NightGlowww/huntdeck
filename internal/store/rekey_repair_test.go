package store

import (
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"

	"github.com/mdpsec/huntdeck/internal/db"
)

func TestMigration0089RepairsRekeyAndFirstInScope(t *testing.T) {
	ctx := context.Background()
	d, err := db.Open(ctx, filepath.Join(t.TempDir(), "huntdeck.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()

	migrations, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	var pre89, upTo89 []db.Migration
	for _, m := range migrations {
		if m.Version < 89 {
			pre89 = append(pre89, m)
		}
		if m.Version <= 89 {
			upTo89 = append(upTo89, m)
		}
	}
	if len(pre89) == len(upTo89) {
		t.Fatal("expected migration 0089 to exist")
	}
	if _, err := d.Migrate(ctx, pre89, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}

	const (
		t1 = "2026-09-01T12:00:00.000Z"
		t2 = "2026-09-10T12:00:00.000Z"
		t3 = "2026-09-15T12:00:00.000Z"
	)

	_, err = d.W.ExecContext(ctx, `
		INSERT INTO poll_runs (id, platform, mode, trigger, status, listing_complete, started_at, finished_at)
		VALUES (1, 'fake', 'full', 'manual', 'ok', 1, ?1, ?1);

		INSERT INTO programs (id, platform, handle, name, url, private, state, offers_bounty, first_seen_at, last_seen_at, scope_changed_at)
		VALUES
			(1, 'fake', 'oos-first', 'OOS First', 'https://example.com/oos-first', 0, 'open', 1, ?1, ?3, ?3),
			(2, 'fake', 'rekey-base', 'Rekey Base', 'https://example.com/rekey-base', 0, 'open', 1, ?1, ?2, ?2),
			(3, 'fake', 'rekey-dated', 'Rekey Dated', 'https://example.com/rekey-dated', 0, 'open', 1, ?1, ?3, ?3),
			(4, 'fake', 'priv-vis', 'Priv Vis', 'https://example.com/priv-vis', 1, 'open', 1, ?1, ?2, ?2);

		INSERT INTO scope_entries (id, program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier,
			bounty_eligible, platform_created_at, content_hash, first_seen_at, updated_at, added_at, added_bound, removed_at)
		VALUES
			-- Program 1: OOS-first at t1, then first in-scope at t2 (contaminated), then genuine later asset at t3.
			(1, 1, 'oos1', 0, 'domain', 'DOMAIN', 'oos.example', 0, NULL, 'h1', ?1, ?1, ?1, 0, NULL),
			(2, 1, 'in1', 1, 'domain', 'DOMAIN', 'first.example', 1, NULL, 'h2', ?2, ?2, ?2, 0, NULL),
			(3, 1, 'in2', 1, 'domain', 'DOMAIN', 'genuine.example', 1, NULL, 'h3', ?3, ?3, ?3, 0, NULL),

			-- Program 2: baseline rekey twin (old added_at=NULL -> restored added_at=NULL, added_bound=1).
			(4, 2, 'old-k1', 1, 'url', 'URL', 'https://app.rekey.example/', 1, NULL, 'h4', ?1, ?1, NULL, 0, ?2),
			(5, 2, 'new-k1', 1, 'url', 'URL', 'http://app.rekey.example', 1, NULL, 'h5', ?2, ?2, ?2, 0, NULL),

			-- Program 3: dated rekey twin (old added_at=t1, added_bound=0) plus a genuine later asset at t3.
			(6, 3, 'old-k2', 1, 'url', 'URL', 'https://api.rekey2.example', 1, NULL, 'h6', ?1, ?1, ?1, 0, ?2),
			(7, 3, 'new-k2', 1, 'url', 'URL', 'api.rekey2.example/', 1, NULL, 'h7', ?2, ?2, ?2, 0, NULL),
			(8, 3, 'genuine-3', 1, 'domain', 'DOMAIN', 'later.rekey2.example', 1, NULL, 'h8', ?3, ?3, ?3, 0, NULL),

			-- Program 4: private program with OOS-first + first in-scope repair alongside visibility program_added.
			(9, 4, 'priv-oos', 0, 'domain', 'DOMAIN', 'oos.priv.example', 0, NULL, 'h9', ?1, ?1, ?1, 0, NULL),
			(10, 4, 'priv-in', 1, 'domain', 'DOMAIN', 'app.priv.example', 1, NULL, 'h10', ?2, ?2, ?2, 0, NULL);

		INSERT INTO changes (id, occurred_at, poll_run_id, program_id, scope_entry_id, kind, field, old_value, new_value)
		VALUES
			-- Program 1: fake scope_added on entry 2, genuine scope_added on entry 3.
			(1, ?2, 1, 1, 2, 'scope_added', 'in_scope', '', 'first.example'),
			(2, ?3, 1, 1, 3, 'scope_added', 'in_scope', '', 'genuine.example'),

			-- Program 2: paired fake scope_removed (entry 4) and scope_added (entry 5) at t2.
			(3, ?2, 1, 2, 4, 'scope_removed', 'in_scope', 'https://app.rekey.example/', ''),
			(4, ?2, 1, 2, 5, 'scope_added', 'in_scope', '', 'http://app.rekey.example'),

			-- Program 3: paired fake scope_removed (entry 6) and scope_added (entry 7) at t2, plus genuine scope_added on entry 8 at t3.
			(5, ?2, 1, 3, 6, 'scope_removed', 'in_scope', 'https://api.rekey2.example', ''),
			(6, ?2, 1, 3, 7, 'scope_added', 'in_scope', '', 'api.rekey2.example/'),
			(7, ?3, 1, 3, 8, 'scope_added', 'in_scope', '', 'later.rekey2.example'),

			-- Program 4: private program_added visibility change + fake scope_added on entry 10.
			(8, ?2, 1, 4, NULL, 'program_added', 'visibility', '', 'private'),
			(9, ?2, 1, 4, 10, 'scope_added', 'in_scope', '', 'app.priv.example');
	`, t1, t2, t3)
	if err != nil {
		t.Fatal(err)
	}

	n, err := d.Migrate(ctx, upTo89, t.TempDir(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("Migrate 0089: %v", err)
	}
	if n != 1 {
		t.Fatalf("applied %d migrations, want 1", n)
	}

	entryState := func(id int64) (addedAt sql.NullString, addedBound int) {
		t.Helper()
		if err := d.R.QueryRowContext(ctx, `SELECT added_at, added_bound FROM scope_entries WHERE id = ?`, id).Scan(&addedAt, &addedBound); err != nil {
			t.Fatal(err)
		}
		return addedAt, addedBound
	}

	// OOS-first -> first in-scope entries get added_bound=1.
	for _, id := range []int64{2, 10} {
		at, bound := entryState(id)
		if !at.Valid || at.String != t2 || bound != 1 {
			t.Errorf("first-in-scope entry %d: added_at=%v added_bound=%d, want %s bound=1", id, at, bound, t2)
		}
	}

	// Rekey twin (baseline old entry -> NULL added_at, bound=1).
	if at, bound := entryState(5); at.Valid || bound != 1 {
		t.Errorf("baseline rekey live entry 5: added_at=%v added_bound=%d, want NULL bound=1", at, bound)
	}

	// Rekey twin (dated old entry -> restored t1 added_at, bound=0).
	if at, bound := entryState(7); !at.Valid || at.String != t1 || bound != 0 {
		t.Errorf("dated rekey live entry 7: added_at=%v added_bound=%d, want %s bound=0", at, bound, t1)
	}

	// Genuine later assets remain unbound at t3.
	for _, id := range []int64{3, 8} {
		at, bound := entryState(id)
		if !at.Valid || at.String != t3 || bound != 0 {
			t.Errorf("genuine later entry %d: added_at=%v added_bound=%d, want %s bound=0", id, at, bound, t3)
		}
	}

	// Remaining changes: fake scope_added/scope_removed deleted, genuine later assets and private program_added preserved.
	rows, err := d.R.QueryContext(ctx, `SELECT id FROM changes ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var gotChanges []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		gotChanges = append(gotChanges, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantChanges := []int64{2, 7, 8}
	if !slices.Equal(gotChanges, wantChanges) {
		t.Fatalf("remaining changes = %v, want %v", gotChanges, wantChanges)
	}

	// Verify visibility change #8 still has field='visibility' and new_value='private'.
	var kind, field, newVal string
	if err := d.R.QueryRowContext(ctx, `SELECT kind, field, new_value FROM changes WHERE id = 8`).Scan(&kind, &field, &newVal); err != nil {
		t.Fatal(err)
	}
	if kind != "program_added" || field != "visibility" || newVal != "private" {
		t.Errorf("visibility change = (%q, %q, %q), want (program_added, visibility, private)", kind, field, newVal)
	}

	// Verify recomputed programs.scope_changed_at.
	progChanged := func(id int64) sql.NullString {
		t.Helper()
		var s sql.NullString
		if err := d.R.QueryRowContext(ctx, `SELECT scope_changed_at FROM programs WHERE id = ?`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := progChanged(1); !s.Valid || s.String != t3 {
		t.Errorf("program 1 scope_changed_at = %v, want %s", s, t3)
	}
	if s := progChanged(2); !s.Valid || s.String != t2 {
		t.Errorf("program 2 scope_changed_at = %v, want %s (removed_at of old rekeyed entry)", s, t2)
	}
	if s := progChanged(3); !s.Valid || s.String != t3 {
		t.Errorf("program 3 scope_changed_at = %v, want %s", s, t3)
	}
	if s := progChanged(4); !s.Valid || s.String != t1 {
		t.Errorf("program 4 scope_changed_at = %v, want %s", s, t1)
	}
}
