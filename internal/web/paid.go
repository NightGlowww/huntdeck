package web

import (
	"context"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/humanize"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The Paid page: every report a platform shows a bounty for, one by one,
// disclosed or not (HackerOne Hacktivity, Bugcrowd CrowdStream), newest
// first: a feed of bounties paid. A disclosed one links to the report; the
// rest show the amount, the program and when.

// paidSince are the Paid page's "paid in the last" choices.
var paidSince = []string{"7d", "30d", "90d", "365d"}

// paidMinimums are the Paid page's "at least" bounties.
var paidMinimums = []float64{1000, 5000, 10000, 50000}

// paidFacetParams are what paidFilterFrom reads, less the order.
var paidFacetParams = []string{"platform", "q", "visibility", "min", "disclosed", "since"}

// paidFilterFrom reads the Paid page and API filters.
func paidFilterFrom(q url.Values, now time.Time) store.PaidFilter {
	minimum, _ := strconv.ParseFloat(q.Get("min"), 64)
	return store.PaidFilter{
		Platform:      canonicalPlatform(q.Get("platform")),
		Query:         strings.TrimSpace(q.Get("q")),
		Visibility:    oneOf(q.Get("visibility"), "", "public", "private"),
		MinBounty:     max(0, minimum),
		DisclosedOnly: isTrue(q.Get("disclosed")),
		Since:         addedSince(q.Get("since"), now),
		Sort:          oneOf(q.Get("sort"), "new", "bounty", "took"),
	}
}

type paidData struct {
	Filter    store.PaidFilter
	Rows      []store.PaidRow
	Pager     pager
	Facets    store.PaidFacets
	Platforms []string
	query     url.Values
}

func (d paidData) list() listQuery { return listQuery{"/paid", d.query} }

// Rail is the filter rail's groups.
func (d paidData) Rail() []railGroup {
	l, fc := d.list(), d.Facets
	since := railGroup{Title: "Paid"}
	for i, v := range paidSince {
		o := l.option("Last "+addedLabels[v], "", "since", v, 0, false)
		if i < len(fc.Since) {
			o.Count, o.Counted = fc.Since[i], true
		}
		since.Options = append(since.Options, o)
	}
	bounty := railGroup{Title: "Bounty"}
	for i, m := range paidMinimums {
		label := humanize.MoneyFull(m, "USD") + " or more"
		o := l.option(label, "In the program's currency", "min", strconv.FormatFloat(m, 'f', -1, 64), 0, false)
		if i < len(fc.AtLeast) {
			o.Count, o.Counted = fc.AtLeast[i], true
		}
		bounty.Options = append(bounty.Options, o)
	}
	groups := []railGroup{since, bounty}
	g := railGroup{Title: "Platform"}
	for _, p := range d.Platforms {
		if fc.Platforms[p] > 0 || p == d.Filter.Platform {
			o := l.option(platformLabel(p), "", "platform", p, fc.Platforms[p], true)
			o.Platform = p
			g.Options = append(g.Options, o)
		}
	}
	if len(g.Options) > 1 || d.Filter.Platform != "" {
		groups = append(groups, g)
	}
	// Public and private only where there are private programs (never on
	// a read-only copy, which holds public ones only).
	if fc.Visibility["private"] > 0 || d.Filter.Visibility != "" {
		groups = append(groups, railGroup{Title: "Programs", Options: []railOption{
			l.option("Public", "", "visibility", "public", fc.Visibility["public"], true),
			l.option("Private", "Programs you were invited to", "visibility", "private", fc.Visibility["private"], true),
		}})
	}
	return append(groups, railGroup{Title: "Report", Options: []railOption{
		l.option("Disclosed", "Made public, with a title and a link", "disclosed", "1", fc.Disclosed, true),
	}})
}

// RailView is the filter rail with its search box.
func (d paidData) RailView() railView {
	return railView{Path: "/paid", Search: d.Filter.Query, Placeholder: "Title or program", Label: "Search paid reports",
		Hidden: d.list().hidden("q"), Groups: d.Rail()}
}

// Pills are the active filters.
func (d paidData) Pills() []pill { return d.list().pills(d.Rail()) }

// ClearURL drops every filter, keeping the sort.
func (d paidData) ClearURL() string { return d.list().keeping("sort") }

// SortURL links to the same filters sorted by key, from page 1.
func (d paidData) SortURL(key string) string {
	if key == "new" {
		key = ""
	}
	return d.list().with("sort", key)
}

// Sum is what the listed reports paid, biggest currency first ("$1.2M ·
// €40k"); SumFull has the full amounts, for its tooltip.
func (d paidData) Sum() string { s, _ := d.sum(); return s }

// SumFull is Sum in full amounts.
func (d paidData) SumFull() string { _, f := d.sum(); return f }

func (d paidData) sum() (short, full string) {
	type c struct {
		cur string
		v   float64
	}
	var cs []c
	for cur, v := range d.Facets.Sum {
		if v > 0 {
			cs = append(cs, c{cur, v})
		}
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].v > cs[j].v })
	var s, f []string
	for _, x := range cs {
		s = append(s, humanize.Money(x.v, x.cur))
		f = append(f, humanize.MoneyFull(x.v, x.cur))
	}
	return strings.Join(s, " · "), strings.Join(f, " · ")
}

// Hidden is how many of the listed reports were paid an amount the program
// doesn't show.
func (d paidData) Hidden() int { return d.Facets.Hidden }

// paidSource is where the platform lists a program's paid reports, with
// its name: HackerOne's Hacktivity or Bugcrowd's CrowdStream ("" elsewhere).
// An undisclosed report has no page of its own, so this is the nearest.
func paidSource(p store.ProgramRef) (name, link string) {
	h := url.PathEscape(p.Handle)
	switch p.Platform {
	case "hackerone":
		return "Hacktivity", "https://hackerone.com/" + h + "/hacktivity"
	case "bugcrowd":
		return "CrowdStream", "https://bugcrowd.com/engagements/" + h + "/crowdstream"
	}
	return "", ""
}

// SourceName is paidSource's name for r's program.
func (d paidData) SourceName(r store.PaidRow) string { n, _ := paidSource(r.Program); return n }

// SourceURL is paidSource's link for r's program.
func (d paidData) SourceURL(r store.PaidRow) string { _, l := paidSource(r.Program); return l }

const paidPerPage = 100

type paidRows struct {
	rows  []store.PaidRow
	total int
}

// paidPage reads a page of paid reports and the rail's counts.
func (s *server) paidPage(ctx context.Context, q url.Values, f store.PaidFilter, page int) ([]store.PaidRow, int, store.PaidFacets, error) {
	if page < 1 {
		page = 1
	}
	key := "paid-rows:" + facetKey(q, "platform", "q", "visibility", "min", "disclosed", "since", "sort") + "&page=" + strconv.Itoa(page)
	p, err := store.Memo(ctx, s.Store, key, func(ctx context.Context) (paidRows, error) {
		rows, total, err := s.Store.Paid(ctx, f)
		return paidRows{rows: rows, total: total}, err
	})
	if err != nil {
		return nil, 0, store.PaidFacets{}, err
	}
	now := s.now(ctx)
	cutoffs := make([]time.Time, len(paidSince))
	for i, v := range paidSince {
		cutoffs[i] = addedSince(v, now)
	}
	facets, err := store.Memo(ctx, s.Store, "paid-facets:"+facetKey(q, paidFacetParams...), func(ctx context.Context) (store.PaidFacets, error) {
		return s.Store.PaidFacetsFor(ctx, f, cutoffs, paidMinimums)
	})
	return p.rows, p.total, facets, err
}

func (s *server) paid(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := pageFrom(r)
	f := paidFilterFrom(q, s.now(r.Context()))
	f.Limit, f.Offset = paidPerPage, (page-1)*paidPerPage
	rows, total, facets, err := s.paidPage(r.Context(), q, f, page)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "paid", pageData{Title: "Bounty payouts", Nav: "paid", Data: paidData{
		Filter: f, Rows: rows, Pager: newPager(r, paidPerPage, total), Facets: facets, Platforms: s.platformNames(), query: q,
	}})
}

// apiPaid lists paid reports across programs, newest first by default,
// with the Paid page's filters (limit, default 100, max 1000; offset).
func (s *server) apiPaid(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := paidFilterFrom(q, s.now(r.Context()))
	f.Limit = clampInt(q.Get("limit"), 100, 1, 1000)
	f.Offset = clampInt(q.Get("offset"), 0, 0, 1<<30)
	rows, total, err := s.Store.Paid(r.Context(), f)
	if err != nil {
		s.apiServerError(w, r, err)
		return
	}
	out := apiPaidListJSON{Total: total, Reports: []apiPaidRow{}}
	for _, p := range rows {
		row := apiPaidRow{ID: p.ReportID, Bounty: p.Bounty, Currency: p.Currency, PaidAt: p.PaidAt, PaidAtDisclosed: p.ByDisclosure, PaidAtResolution: p.ByResolution, SubmittedAt: p.SubmittedAt,
			Reporter: p.Reporter, Disclosed: p.Disclosed(), Title: p.Title, URL: p.URL, Severity: p.Severity,
			Program: refJSON(p.Program)}
		if d := p.Days(); d >= 0 {
			row.DaysToPaid = &d
		}
		if p.Priority > 0 {
			row.Priority = "P" + strconv.Itoa(p.Priority)
			row.Severity = p.SevKey() // as HackerOne names them
		}
		_, row.SourceURL = paidSource(p.Program)
		out.Reports = append(out.Reports, row)
	}
	writeJSON(w, http.StatusOK, out)
}
