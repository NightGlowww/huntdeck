package store

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func batchDaysExec(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	if _, err := s.db.W.ExecContext(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func batchDaysProgram(t *testing.T, s *Store, name, platformName, currency, state string, private, paying bool) int64 {
	t.Helper()
	var id int64
	err := s.Write(context.Background(), func(tx *Tx) error {
		var err error
		id, err = tx.UpsertProgram(context.Background(), platformName, platform.Program{Handle: name, Name: name, URL: "https://example.com", State: state, Currency: currency, Private: private, OffersBounty: paying})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func batchDaysCompare(t *testing.T, s *Store, since time.Time, platformName, visibility string) map[string]map[string][]ProgramDay {
	t.Helper()
	ctx := context.Background()
	got, err := s.PlatformStatsDays(ctx, since, platformName, visibility)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("batch has %d columns, want 3", len(got))
	}
	for _, column := range []string{DayReports90d, DayPaid90d, DayDecisionHours} {
		want, err := s.PlatformDays(ctx, column, since, platformName, visibility)
		if err != nil {
			t.Fatal(err)
		}
		// Board-derived estimates have map iteration order in both readers.
		// Compare all rows, retaining duplicates, after a stable value ordering.
		order := func(a, b ProgramDay) int {
			if a.ProgramID != b.ProgramID {
				if a.ProgramID < b.ProgramID {
					return -1
				}
				return 1
			}
			if n := a.Day.Compare(b.Day); n != 0 {
				return n
			}
			if n := strings.Compare(a.Currency, b.Currency); n != 0 {
				return n
			}
			if a.Value < b.Value {
				return -1
			}
			if a.Value > b.Value {
				return 1
			}
			return 0
		}
		for _, rows := range want {
			slices.SortFunc(rows, order)
		}
		for _, rows := range got[column] {
			slices.SortFunc(rows, order)
		}
		if !reflect.DeepEqual(got[column], want) {
			t.Fatalf("batch %s differs from independent column read", column)
		}
	}
	return got
}

func TestPlatformStatsDaysLastObservationAndFilters(t *testing.T) {
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	ids := map[string]int64{}
	for _, p := range []struct {
		name, platform, currency, state string
		private, paying, removed        bool
	}{
		{"public", "alpha", "USD", "open", false, true, false}, {"private", "alpha", "EUR", "open", true, true, false},
		{"other", "beta", "JPY", "open", false, true, false}, {"free", "alpha", "USD", "open", false, false, false},
		{"paused", "alpha", "EUR", "paused", false, true, false}, {"gone", "alpha", "USD", "open", false, true, true},
	} {
		id := batchDaysProgram(t, s, p.name, p.platform, p.currency, p.state, p.private, p.paying)
		ids[p.name] = id
		if p.removed {
			batchDaysExec(t, s, `UPDATE programs SET removed_at=? WHERE id=?`, ts(now), id)
		}
		for _, row := range []struct {
			at, currency         string
			reports, paid, hours any
		}{
			{"2026-09-30T23:59:00.000Z", "USD", 999, 999.0, 999.0},
			{"2026-10-01T01:00:00.000Z", "", 10, 1.125, 3.75},
			{"2026-10-01T02:00:00.000Z", "EUR", nil, 2.25, nil},
			{"2026-10-01T03:00:00.000Z", "JPY", 20, nil, 0.0},
			{"2026-10-01T04:00:00.000Z", "CAD", nil, nil, nil},
			{"2026-10-02T01:00:00.000Z", "", 0, 0.0, nil},
			{"2026-10-02T12:00:00.000Z", "CAD", nil, nil, 5.0},
			// The existing contract has no upper cutoff; do not drop future rows.
			{"2026-12-01T01:00:00.000Z", "USD", 2, 3.0, 4.0},
		} {
			batchDaysExec(t, s, `INSERT INTO program_public_stats (program_id,captured_at,currency,reports_90d,bounties_paid_90d,validation_hours) VALUES (?,?,?,?,?,?)`, id, row.at, row.currency, row.reports, row.paid, row.hours)
		}
	}
	since := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ name, platform, visibility string }{
		{"all", "", ""}, {"public", "", "public"}, {"private", "", "private"}, {"platform", "alpha", ""},
		{"platform-private", "alpha", "private"}, {"other-platform", "beta", ""}, {"empty", "missing", ""},
	} {
		t.Run(tc.name, func(t *testing.T) { batchDaysCompare(t, s, since, tc.platform, tc.visibility) })
	}
	all := batchDaysCompare(t, s, since, "", "")
	for _, tc := range []struct {
		column, currency string
		value            float64
	}{
		{DayReports90d, "JPY", 20}, {DayPaid90d, "EUR", 2.25}, {DayDecisionHours, "JPY", 0},
	} {
		found := false
		for _, d := range all[tc.column]["alpha"] {
			if d.ProgramID == ids["gone"] {
				t.Fatal("removed program contributes days")
			}
			if d.ProgramID == ids["public"] && d.Day.Equal(since) {
				found = true
				if d.Value != tc.value || d.Currency != tc.currency {
					t.Fatalf("%s lost last non-null value or its currency", tc.column)
				}
			}
		}
		if !found {
			t.Fatalf("%s omitted a valid observation", tc.column)
		}
	}
	paidPaused, paidZero := false, false
	for _, d := range all[DayPaid90d]["alpha"] {
		if d.ProgramID == ids["free"] {
			t.Fatal("non-paying program contributes paid days")
		}
		if d.ProgramID == ids["paused"] {
			paidPaused = true
		}
		if d.ProgramID == ids["public"] && d.Day.Equal(since.AddDate(0, 0, 1)) {
			paidZero = d.Value == 0 && d.Currency == "USD"
		}
	}
	if !paidPaused || !paidZero {
		t.Fatal("paused programs or a true zero/currency fallback were lost")
	}
}

func batchCompensationFixture(t *testing.T) (*Store, time.Time) {
	t.Helper()
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	s := newTestStore(t, func() time.Time { return now })
	accepted := batchDaysProgram(t, s, "accepted", "alpha", "USD", "open", false, true)
	board := batchDaysProgram(t, s, "board", "beta", "EUR", "open", true, true)
	batchDaysExec(t, s, `UPDATE programs SET accepted_since='2026-06-01T00:00:00.000Z',stats_at=? WHERE id=?`, ts(now), accepted)
	batchDaysExec(t, s, `INSERT INTO program_public_stats (program_id,captured_at,currency,avg_bounty_high) VALUES (?,?,'USD',100)`, accepted, ts(now))
	for i, r := range []struct {
		at       string
		priority int
	}{{"2026-09-15T00:00:00.000Z", 2}, {"2026-10-01T00:00:00.000Z", 5}} {
		batchDaysExec(t, s, `INSERT INTO accepted_reports (program_id,report_id,accepted_at,priority,first_seen_at,updated_at) VALUES (?,?,?,?,?,?)`, accepted, i, r.at, r.priority, ts(now), ts(now))
	}
	const captured = "2026-10-15T00:00:00.000Z"
	batchDaysExec(t, s, `UPDATE programs SET stats_at=? WHERE id=?`, captured, board)
	batchDaysExec(t, s, `INSERT INTO program_public_stats (program_id,captured_at,currency,accepted_reports,points_all,bounties_paid,bounties_paid_90d,counted_days) VALUES (?,?,'EUR',100,1000,1000,300,90)`, board, captured)
	err := s.Write(context.Background(), func(tx *Tx) error {
		points := []int{100, 100, 200}
		months := make([]platform.LeaderboardMonth, 3)
		for i := range months {
			months[i] = platform.LeaderboardMonth{Month: time.Date(2026, time.July+time.Month(i), 1, 0, 0, 0, 0, time.UTC), Points: &points[i], Hunters: 2}
		}
		return tx.SaveLeaderboardMonths(context.Background(), board, months)
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
}

func TestPlatformStatsDaysPaidCompensation(t *testing.T) {
	s, since := batchCompensationFixture(t)
	for _, visibility := range []string{"", "public", "private"} {
		t.Run("visibility="+visibility, func(t *testing.T) { batchDaysCompare(t, s, since, "", visibility) })
	}
	got := batchDaysCompare(t, s, since, "", "")
	accepted, board := false, false
	for _, d := range got[DayPaid90d]["alpha"] {
		if d.Day.Equal(s.Now().Truncate(24*time.Hour)) && d.Value == 100 && d.Currency == "USD" {
			accepted = true
		}
	}
	for _, d := range got[DayPaid90d]["beta"] {
		if d.Day.Equal(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)) && d.Value == 400 && d.Currency == "EUR" {
			board = true
		}
	}
	if !accepted || !board {
		t.Fatal("fixture did not exercise both paid compensation paths")
	}
	if len(got[DayReports90d])+len(got[DayDecisionHours]) != 0 {
		t.Fatal("paid compensation leaked into another column")
	}
}

func TestPlatformStatsDaysSQLFailures(t *testing.T) {
	for _, table := range []string{"program_public_stats", "accepted_reports", "leaderboard_months"} {
		t.Run(table, func(t *testing.T) {
			s, since := batchCompensationFixture(t)
			// All three input stages must return their real SQL failure.
			batchDaysExec(t, s, `ALTER TABLE `+table+` RENAME TO batch_unavailable`)
			if _, err := s.PlatformStatsDays(context.Background(), since, "", ""); err == nil {
				t.Fatal("unreadable input returned success")
			}
			batchDaysExec(t, s, `ALTER TABLE batch_unavailable RENAME TO `+table)
			batchDaysCompare(t, s, since, "", "")
		})
	}
}

func TestPlatformStatsDaysCancellation(t *testing.T) {
	for _, waiting := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancelled", true: "waiting-for-reader"}[waiting], func(t *testing.T) {
			s := newTestStore(t, nil)
			var ctx context.Context
			var cancel context.CancelFunc
			want := context.Canceled
			if waiting {
				s.db.R.SetMaxOpenConns(1)
				conn, err := s.db.R.Conn(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
				want = context.DeadlineExceeded
			} else {
				ctx, cancel = context.WithCancel(context.Background())
				cancel()
			}
			defer cancel()
			_, err := s.PlatformStatsDays(ctx, s.Now().AddDate(-1, 0, 0), "", "")
			if !errors.Is(err, want) {
				t.Fatalf("cancellation = %v, want %v", err, want)
			}
		})
	}
}

func TestPlatformStatsDaysLongWindowAndInvalidDate(t *testing.T) {
	s := newTestStore(t, nil)
	id := batchDaysProgram(t, s, "long-window", "alpha", "USD", "open", false, true)
	start := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	tx, err := s.db.W.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 370 {
		_, err = tx.ExecContext(context.Background(), `INSERT INTO program_public_stats (program_id,captured_at,currency,reports_90d,bounties_paid_90d,validation_hours) VALUES (?,?,'USD',?,?,?)`, id, ts(start.AddDate(0, 0, i)), i, float64(i)+0.125, float64(i)+0.375)
		if err != nil {
			_ = tx.Rollback()
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got := batchDaysCompare(t, s, start, "", "")
	for _, column := range []string{DayReports90d, DayPaid90d, DayDecisionHours} {
		if len(got[column]["alpha"]) != 370 {
			t.Fatal("date cache truncated the observed window")
		}
	}
	batchDaysExec(t, s, `INSERT INTO program_public_stats (program_id,captured_at,reports_90d) VALUES (?,'not-a-date',1)`, id)
	if _, err = s.PlatformStatsDays(context.Background(), start, "", ""); err == nil {
		t.Fatal("invalid observed date returned success")
	}
}
