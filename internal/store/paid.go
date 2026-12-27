package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Paid reports: every report a platform shows a bounty for, one by one,
// disclosed or not. HackerOne's Hacktivity lists resolved reports with their
// bounty whether or not they were made public (resolved_reports, and
// disclosed_reports once they are); Bugcrowd's CrowdStream shows an amount
// on some accepted reports (accepted_reports). Intigriti and YesWeHack only
// publish totals, so they have none.
//
// A program can hide the amount: Hacktivity still says the report's latest
// activity was a bounty awarded (action "bounty"), or a disclosed report's
// timeline shows one, so it's listed with no bounty. An undisclosed one
// whose bounty came before its resolution and hid the amount can't be told
// from a report that paid nothing, so it's left out.
//
// A disclosed report is dated by its first bounty awarded where its
// timeline was read (see migration 0082), else its resolution; failing
// both, its disclosure (by_disclosure), which can be years after it was
// paid.
//
// An undisclosed HackerOne report is dated by its latest activity on
// Hacktivity. Where that's a bounty, it's the date one was awarded; where
// it's the resolution (or swag), any bounty came on or before it
// (by_resolution), and a program can close an old report years after
// paying it.
//
// A HackerOne report can be in both of its tables (seen resolved, disclosed
// later): it counts once, as the disclosed one, with its title and link.

// paidUnion is every paid report as one table: program_id, report_id,
// bounty (NULL when the amount is hidden), reporter, submitted_at, paid_at (resolved on HackerOne, accepted
// on Bugcrowd; a disclosed report's disclosure when its resolution wasn't
// seen; its submission from either), title, url and severity (disclosed only), priority (Bugcrowd's 1
// to 5, else 0), by_disclosure (1 when paid_at is that disclosure, so
// when it was paid isn't known) and by_resolution (1 when paid_at is a
// later activity than the bounty: it was paid on or before). award_at is
// strictly an observed award event. Never substitute the feed's display date.
const paidUnion = `WITH paid AS (
	SELECT r.program_id, r.report_id, r.bounty, r.reporter, r.submitted_at, r.resolved_at AS paid_at,
		'' AS title, '' AS url, '' AS severity, 0 AS priority, 0 AS by_disclosure, r.action <> 'bounty' AS by_resolution,
		CASE WHEN r.action = 'bounty' THEN r.resolved_at END AS award_at
	FROM resolved_reports r
	WHERE (r.bounty > 0 OR (r.bounty IS NULL AND r.action = 'bounty')) AND NOT EXISTS (SELECT 1 FROM disclosed_reports d WHERE d.program_id = r.program_id AND d.report_id = r.report_id)
	UNION ALL
	SELECT d.program_id, d.report_id, d.bounty, d.reporter, COALESCE(d.submitted_at, r.submitted_at),
		COALESCE(d.bounty_awarded_at, d.resolved_at, r.resolved_at, d.disclosed_at),
		d.title, d.url, d.severity, 0, COALESCE(d.bounty_awarded_at, d.resolved_at, r.resolved_at) IS NULL, 0,
		CASE WHEN r.action = 'bounty' AND (d.bounty_awarded_at IS NULL OR r.resolved_at > d.bounty_awarded_at)
			THEN r.resolved_at ELSE d.bounty_awarded_at END
	FROM disclosed_reports d LEFT JOIN resolved_reports r ON r.program_id = d.program_id AND r.report_id = d.report_id
	WHERE d.bounty > 0 OR (d.bounty IS NULL AND (r.action = 'bounty' OR d.bounties_awarded > 0))
	UNION ALL
	SELECT a.program_id, a.report_id, a.bounty, a.reporter, a.submitted_at, a.accepted_at, '', '', '', COALESCE(a.priority, 0), 0, 0, NULL
	FROM accepted_reports a WHERE a.bounty > 0
)`

// PaidFilter selects paid reports across programs.
type PaidFilter struct {
	Platform      string
	Query         string // matches the program name or handle, the reporter or a disclosed report's title
	Visibility    string // "public", "private" or "" for both
	MinBounty     float64
	DisclosedOnly bool
	Since         time.Time // paid at or after
	Sort          string    // "new" (default), "bounty" or "took" (longest from submission first; see Paid)
	Limit         int
	Offset        int
}

// where is the WHERE clause (or "") for f, on paid x and programs p, with
// its arguments.
func (f PaidFilter) where() (string, []any) {
	var conds []string
	var args []any
	if f.Platform != "" {
		conds = append(conds, "p.platform = ?")
		args = append(args, f.Platform)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		conds = append(conds, `(lower(p.name) LIKE ? ESCAPE '\' OR lower(p.handle) LIKE ? ESCAPE '\' OR lower(x.reporter) LIKE ? ESCAPE '\' OR lower(x.title) LIKE ? ESCAPE '\')`)
		args = append(args, likeEscape(q), likeEscape(q), likeEscape(q), likeEscape(q))
	}
	switch f.Visibility {
	case "public":
		conds = append(conds, "p.private = 0")
	case "private":
		conds = append(conds, "p.private = 1")
	}
	if f.MinBounty > 0 {
		conds = append(conds, "x.bounty >= ?")
		args = append(args, f.MinBounty)
	}
	if f.DisclosedOnly {
		conds = append(conds, "x.url <> ''")
	}
	if !f.Since.IsZero() {
		conds = append(conds, "x.paid_at >= ?")
		args = append(args, ts(f.Since))
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	return where, args
}

// PaidRow is one paid report with its program.
type PaidRow struct {
	Program     ProgramRef
	Currency    string // the program's
	ReportID    string
	Bounty      *float64 // nil when the platform hides the amount
	Reporter    string
	SubmittedAt *time.Time
	PaidAt      time.Time
	// Title, URL and Severity are a disclosed report's; empty otherwise.
	Title, URL, Severity string
	Priority             int // Bugcrowd's P1 to P5; 0 elsewhere
	// ByDisclosure says PaidAt is a disclosed report's disclosure: its
	// resolution wasn't seen, so when it was paid isn't known.
	ByDisclosure bool
	// ByResolution says PaidAt is the report's resolution (or another
	// activity after its bounty): it was paid on or before, and Days is the
	// most it took.
	ByResolution bool
}

// Disclosed reports whether the report was made public (and so has a link).
func (r PaidRow) Disclosed() bool { return r.URL != "" }

// Days is how many days the report took from submission to being paid
// (at most, where ByResolution), or -1 if that isn't known. A date without
// a time (Bugcrowd's accepted) on the day it was submitted is 0.
func (r PaidRow) Days() int {
	if r.SubmittedAt == nil || r.ByDisclosure {
		return -1
	}
	if r.PaidAt.Before(*r.SubmittedAt) {
		if r.PaidAt.UTC().Format(time.DateOnly) == r.SubmittedAt.UTC().Format(time.DateOnly) {
			return 0
		}
		return -1
	}
	return int(r.PaidAt.Sub(*r.SubmittedAt).Hours() / 24)
}

// SevKey is the severity class: a disclosed report's severity, or
// Bugcrowd's priority as one (P1 critical down to P5 none); "" for none.
func (r PaidRow) SevKey() string {
	if r.Severity != "" && r.Severity != platform.SeverityNone {
		return r.Severity
	}
	switch r.Priority {
	case 1:
		return platform.SeverityCritical
	case 2:
		return platform.SeverityHigh
	case 3:
		return platform.SeverityMedium
	case 4:
		return platform.SeverityLow
	case 5:
		return platform.SeverityNone
	}
	return ""
}

// Paid returns one page of paid reports matching f and the total. Sorted by
// "took", reports whose payment date is known come first, then those paid
// on or before their resolution (by its upper bound), then the rest.
func (s *Store) Paid(ctx context.Context, f PaidFilter) ([]PaidRow, int, error) {
	where, args := f.where()
	from := ` FROM paid x CROSS JOIN programs p ON p.id = x.program_id` + where

	var total int
	if err := s.db.R.QueryRowContext(ctx, paidUnion+` SELECT COUNT(*)`+from, args...).Scan(&total); err != nil { //nolint:gosec // constant fragments; values are bound parameters
		return nil, 0, fmt.Errorf("paid reports: count: %w", err)
	}
	order := "x.paid_at DESC, x.bounty DESC, x.report_id"
	switch f.Sort {
	case "bounty":
		order = "x.bounty DESC NULLS LAST, x.paid_at DESC, x.report_id"
	case "took":
		order = "x.by_disclosure OR x.submitted_at IS NULL, x.by_resolution, julianday(x.paid_at) - julianday(x.submitted_at) DESC, x.paid_at DESC, x.report_id"
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	//nolint:gosec // constant fragments; values are bound parameters
	q := paidUnion + ` SELECT x.report_id, x.bounty, x.reporter, x.submitted_at, x.paid_at, x.title, x.url, x.severity, x.priority, x.by_disclosure, x.by_resolution,
			p.id, p.platform, p.handle, p.name, p.url, p.private, p.state, p.currency` + from + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	rows, err := s.db.R.QueryContext(ctx, q, append(args, limit, max(0, f.Offset))...)
	if err != nil {
		return nil, 0, fmt.Errorf("paid reports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []PaidRow
	for rows.Next() {
		var r PaidRow
		p := &r.Program
		var submitted sql.NullString
		var paidAt string
		if err := rows.Scan(&r.ReportID, &r.Bounty, &r.Reporter, &submitted, &paidAt, &r.Title, &r.URL, &r.Severity, &r.Priority, &r.ByDisclosure, &r.ByResolution,
			&p.ID, &p.Platform, &p.Handle, &p.Name, &p.URL, &p.Private, &p.State, &r.Currency); err != nil {
			return nil, 0, err
		}
		r.SubmittedAt, r.PaidAt = parseTSPtr(submitted), parseTS(paidAt)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// PaidFacets counts the Paid page's choices (see PaidFacetsFor).
type PaidFacets struct {
	Platforms  map[string]int
	Visibility map[string]int // "public", "private"
	Since      []int          // per cutoff given, in order
	AtLeast    []int          // per minimum bounty given, in order
	Disclosed  int
	Hidden     int                // of the listed reports, how many hide the amount
	Sum        map[string]float64 // what the listed reports paid, by currency, where shown
}

func uniqueDesc(vals []float64) []float64 {
	if len(vals) == 0 {
		return nil
	}
	out := slices.Clone(vals)
	slices.Sort(out)
	slices.Reverse(out)
	return slices.Compact(out)
}

// PaidFacetsFor counts, for f, the reports each other platform, visibility,
// "paid since" cutoff, minimum bounty and "disclosed only" would list, and
// what the reports f lists paid in all.
func (s *Store) PaidFacetsFor(ctx context.Context, f PaidFilter, cutoffs []time.Time, minimums []float64) (PaidFacets, error) {
	out := PaidFacets{Platforms: map[string]int{}, Visibility: map[string]int{}, Since: make([]int, len(cutoffs)),
		AtLeast: make([]int, len(minimums)), Sum: map[string]float64{}}
	rest := PaidFilter{Query: f.Query}
	where, args := rest.where()
	since := "0"
	var bargs []any
	if len(cutoffs) > 0 {
		since = "CASE"
		for i, c := range cutoffs {
			since += fmt.Sprintf(" WHEN x.paid_at >= ? THEN %d", i)
			bargs = append(bargs, ts(c))
		}
		since += fmt.Sprintf(" ELSE %d END", len(cutoffs))
	}
	inSince := "1"
	if !f.Since.IsZero() {
		inSince = "x.paid_at >= ?"
		bargs = append(bargs, ts(f.Since))
	}
	okMinExpr := "1"
	if f.MinBounty > 0 {
		okMinExpr = "COALESCE(x.bounty >= ?, 0)"
		bargs = append(bargs, f.MinBounty)
	}
	desc := uniqueDesc(minimums)
	tierExpr := "0"
	if len(desc) > 0 {
		tierExpr = "CASE"
		for i, m := range desc {
			tierExpr += fmt.Sprintf(" WHEN x.bounty >= ? THEN %d", i)
			bargs = append(bargs, m)
		}
		tierExpr += fmt.Sprintf(" ELSE %d END", len(desc))
	}
	//nolint:gosec // constant fragments; values are bound parameters
	rows, err := s.db.R.QueryContext(ctx, paidUnion+` SELECT p.platform, p.private, p.currency, `+since+`, `+inSince+`, x.url <> '',
		`+okMinExpr+`, x.bounty IS NULL, `+tierExpr+`, COUNT(*), SUM(x.bounty)
		FROM paid x CROSS JOIN programs p ON p.id = x.program_id`+where+` GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9`, append(bargs, args...)...)
	if err != nil {
		return out, fmt.Errorf("paid facets: %w", err)
	}
	for rows.Next() {
		var platform, currency string
		var private, inS, disclosed, okMin, hidden bool
		var bucket, tier, n int
		var sum sql.NullFloat64
		if err := rows.Scan(&platform, &private, &currency, &bucket, &inS, &disclosed, &okMin, &hidden, &tier, &n, &sum); err != nil {
			_ = rows.Close()
			return out, err
		}
		vis := "public"
		if private {
			vis = "private"
		}
		okPlatform := f.Platform == "" || platform == f.Platform
		okVis := f.Visibility == "" || vis == f.Visibility
		okDisc := disclosed || !f.DisclosedOnly
		if okVis && inS && okMin && okDisc {
			out.Platforms[platform] += n
		}
		if okPlatform && inS && okMin && okDisc {
			out.Visibility[vis] += n
		}
		if okPlatform && okVis && inS && okDisc {
			for i := bucket; i < len(cutoffs); i++ {
				out.Since[i] += n
			}
		}
		if okPlatform && okVis && inS && okDisc && tier < len(desc) {
			thresh := desc[tier]
			for i, m := range minimums {
				if m <= thresh {
					out.AtLeast[i] += n
				}
			}
		}
		if okPlatform && okVis && inS && okMin && disclosed {
			out.Disclosed += n
		}
		if okPlatform && okVis && inS && okMin && okDisc {
			if sum.Valid {
				out.Sum[currency] += sum.Float64
			}
			if hidden {
				out.Hidden += n
			}
		}
	}
	return out, closeRows(rows)
}
