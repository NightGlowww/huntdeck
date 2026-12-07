package store

import (
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/mdpsec/huntdeck/internal/db"
)

func TestMigration0087RepairsInitialBatchContamination(t *testing.T) {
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
	var pre87 []db.Migration
	for _, m := range migrations {
		if m.Version < 87 {
			pre87 = append(pre87, m)
		}
	}
	if len(pre87) == len(migrations) {
		t.Fatal("expected migration 0087 to exist")
	}
	if _, err := d.Migrate(ctx, pre87, t.TempDir(), slog.New(slog.DiscardHandler)); err != nil {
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
			(1, 'fake', 'acme', 'Acme', 'https://example.com/acme', 0, 'open', 1, ?1, ?3, ?3),
			(2, 'fake', 'globex', 'Globex', 'https://example.com/globex', 0, 'open', 1, ?1, ?1, ?1),
			(3, 'fake', 'initech', 'Initech', 'https://example.com/initech', 0, 'open', 1, ?1, ?1, ?1),
			(4, 'fake', 'umbrella', 'Umbrella', 'https://example.com/umbrella', 0, 'open', 1, ?1, ?2, ?2);

		INSERT INTO scope_entries (id, program_id, entry_key, in_scope, asset_type, platform_asset_type, identifier,
			bounty_eligible, platform_created_at, content_hash, first_seen_at, updated_at, added_at, added_bound)
		VALUES
			-- acme: e1, e2 contaminated initial batch; e3 genuinely added later at t2.
			(1, 1, 'a1', 1, 'domain', 'DOMAIN', 'a.acme.example', 1, NULL, 'h1', ?1, ?3, ?1, 0),
			(2, 1, 'a2', 1, 'domain', 'DOMAIN', 'b.acme.example', 1, NULL, 'h2', ?1, ?1, ?1, 0),
			(3, 1, 'a3', 1, 'domain', 'DOMAIN', 'c.acme.example', 1, NULL, 'h3', ?2, ?2, ?2, 0),
			-- globex: only contaminated initial batch, no subsequent changes.
			(4, 2, 'g1', 1, 'domain', 'DOMAIN', 'a.globex.example', 1, NULL, 'h4', ?1, ?1, ?1, 0),
			-- initech: platform dated initial entry (must not be marked bound or lose its change).
			(5, 3, 'i1', 1, 'domain', 'DOMAIN', 'a.initech.example', 1, ?1, 'h5', ?1, ?1, ?1, 0),
			-- umbrella: proper baseline entry plus a revived entry (old_value='removed').
			(6, 4, 'u1', 1, 'domain', 'DOMAIN', 'base.umbrella.example', 1, NULL, 'h6', ?1, ?1, NULL, 0),
			(7, 4, 'u2', 1, 'domain', 'DOMAIN', 'revived.umbrella.example', 1, NULL, 'h7', ?1, ?2, ?2, 0);

		INSERT INTO changes (id, occurred_at, poll_run_id, program_id, scope_entry_id, kind, field, old_value, new_value)
		VALUES
			(1, ?1, 1, 1, 1, 'scope_added', 'in_scope', '', 'a.acme.example'),
			(2, ?1, 1, 1, 2, 'scope_added', 'in_scope', '', 'b.acme.example'),
			(3, ?3, 1, 1, 1, 'scope_updated', 'instruction', '', 'updated'),
			(4, ?2, 1, 1, 3, 'scope_added', 'in_scope', '', 'c.acme.example'),
			(5, ?1, 1, 2, 4, 'scope_added', 'in_scope', '', 'a.globex.example'),
			(6, ?1, 1, 3, 5, 'scope_added', 'in_scope', '', 'a.initech.example'),
			(7, ?2, 1, 4, 7, 'scope_added', 'in_scope', 'removed', 'revived.umbrella.example');
	`, t1, t2, t3)
	if err != nil {
		t.Fatal(err)
	}

	n, err := d.Migrate(ctx, migrations, t.TempDir(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("Migrate 0087: %v", err)
	}
	if n != len(migrations)-len(pre87) {
		t.Fatalf("applied %d migrations, want %d", n, len(migrations)-len(pre87))
	}

	entryState := func(id int64) (addedAt sql.NullString, addedBound int) {
		t.Helper()
		if err := d.R.QueryRowContext(ctx, `SELECT added_at, added_bound FROM scope_entries WHERE id = ?`, id).Scan(&addedAt, &addedBound); err != nil {
			t.Fatal(err)
		}
		return addedAt, addedBound
	}

	for _, id := range []int64{1, 2, 4} {
		at, bound := entryState(id)
		if !at.Valid || at.String != t1 || bound != 1 {
			t.Errorf("entry %d: added_at=%v added_bound=%d, want %s bound=1", id, at, bound, t1)
		}
	}
	for _, want := range []struct {
		id    int64
		at    string
		valid bool
	}{
		{3, t2, true},
		{5, t1, true},
		{6, "", false},
		{7, t2, true},
	} {
		at, bound := entryState(want.id)
		if at.Valid != want.valid || (want.valid && at.String != want.at) || bound != 0 {
			t.Errorf("entry %d: added_at=%v added_bound=%d, want valid=%v %q bound=0", want.id, at, bound, want.valid, want.at)
		}
	}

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
	wantChanges := []int64{3, 4, 6, 7}
	if len(gotChanges) != len(wantChanges) {
		t.Fatalf("remaining changes = %v, want %v", gotChanges, wantChanges)
	}
	for i := range wantChanges {
		if gotChanges[i] != wantChanges[i] {
			t.Fatalf("remaining changes = %v, want %v", gotChanges, wantChanges)
		}
	}

	progChanged := func(id int64) sql.NullString {
		t.Helper()
		var s sql.NullString
		if err := d.R.QueryRowContext(ctx, `SELECT scope_changed_at FROM programs WHERE id = ?`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := progChanged(1); !s.Valid || s.String != t3 {
		t.Errorf("acme scope_changed_at = %v, want %s", s, t3)
	}
	if s := progChanged(2); s.Valid {
		t.Errorf("globex scope_changed_at = %v, want NULL", s)
	}
	if s := progChanged(3); !s.Valid || s.String != t1 {
		t.Errorf("initech scope_changed_at = %v, want %s", s, t1)
	}
	if s := progChanged(4); !s.Valid || s.String != t2 {
		t.Errorf("umbrella scope_changed_at = %v, want %s", s, t2)
	}
}
