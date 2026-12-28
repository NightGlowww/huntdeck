package web

import (
	"cmp"
	"context"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// The Reports page (/reports): the user's own reports from every platform
// and those added by hand, with what needs them. Private: never in a
// read-only copy (readOnlyHidden).

// reportRow is one report in the list.
type reportRow struct {
	store.MyReport
	Program    store.ProgramRef // ID 0 when HuntDeck doesn't have the program
	StateLabel string
	StateClass string
	Earned     []reports.Amount
	NeedsYou   bool
	Stale      bool
	Quiet      bool
	Decided    bool
	Agreement  string
}

type reportDistPart struct {
	Key, Label, Class, Sw, URL string
	Count                      int
	X, W                       float64
}

type reportPlatformCount struct {
	Key   string
	Count int
}

type reportStatusTab struct {
	Key, Label, Title, URL string
	Count                  int
	On                     bool
}

type reportsView struct {
	RailView       railView
	Pills          []pill
	ClearURL       string
	Rows           []reportRow
	Pager          pager
	Sort           string
	Reverse        bool
	Query          listQuery
	Total          int  // reports stored, before filters
	QuietDays      int  // gone quiet after (Settings › Reports)
	OpenOnly       bool // the list keeps to open reports (the default)
	Open           int
	NeedsYou       int
	Stale          int
	EarnedYTD      []reports.Amount
	Year           int
	Synced         bool // any platform's reports were read
	CanUpdate      bool // Update all: this process can poll
	Dist           []reportDistPart
	PlatformCounts []reportPlatformCount
	StatusTabs     []reportStatusTab
	ReviewTabs     []reportStatusTab
	Reason         string
	Workbench      bool
}

// SortURL is the list sorted by key (again: turned around).
func (v reportsView) SortURL(key string) string {
	l := v.Query.without("rev")
	if key == v.Sort && !v.Reverse {
		l.query.Set("rev", "1")
	}
	return l.with("sort", key)
}

// SortClass marks the column the list is sorted by.
func (v reportsView) SortClass(key string) string { return sortClass(v.Sort == key, v.Reverse) }

const reportsPerPage = 100

// inUSD shows the reports' earnings in US dollars where the exchange rates
// are on (ExchangeRates) and there's a rate for a payment; converted says
// whether any payment was.
func (s *server) inUSD(rs []store.MyReport) ([]store.MyReport, bool) {
	if !s.ExchangeRates {
		return rs, false
	}
	return reports.InUSD(rs)
}

func (s *server) myReports(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all, err := s.Store.MyReports(ctx, store.ReportFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	all, _ = s.inUSD(all)
	now := s.Store.Now()
	quietDays, quiet := s.quietAfter(ctx)
	q := r.URL.Query()
	lq := listQuery{path: "/reports", query: q}
	v := reportsView{Query: lq, Total: len(all), QuietDays: quietDays, Year: now.In(s.shownZone()).Year(), Sort: q.Get("sort"), Reverse: q.Get("rev") == "1"}
	if v.Sort == "" {
		v.Sort = "activity"
	}
	yearStart := time.Date(v.Year, 1, 1, 0, 0, 0, 0, s.shownZone())
	v.EarnedYTD = reports.Earned(all, func(p store.MyPayment) bool { return !p.AwardedAt.Before(yearStart) })
	for _, rep := range all {
		if reports.Open(rep.State) && rep.GoneAt == nil {
			v.Open++
		}
		if reports.NeedsYou(rep, now) {
			v.NeedsYou++
		}
		if reports.Stale(rep, now, quiet) {
			v.Stale++
		}
		if rep.Source == store.ReportFromPlatform {
			v.Synced = true
		}
	}

	f := reportQueryFrom(q, "open", s.shownZone(), now, quiet)
	if f.review.err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Invalid report filters.")
		return
	}
	v.Reason = q.Get("rejection_reason")
	v.Workbench = f.group == "needs_retest" || f.group == "reopened" || f.group == "reopened_then_rejected" || f.group == "retested"
	match := f.match
	count := func(skip string, pick func(store.MyReport) bool) int {
		n := 0
		for _, rep := range all {
			if match(rep, skip) && pick(rep) {
				n++
			}
		}
		return n
	}

	var shown []store.MyReport
	for _, rep := range all {
		if match(rep, "") {
			shown = append(shown, rep)
		}
	}
	sortReports(shown, v.Sort, v.Reverse)
	v.Pager = newPager(r, reportsPerPage, len(shown))
	for _, rep := range shown[min(v.Pager.Offset(), len(shown)):min(v.Pager.Offset()+reportsPerPage, len(shown))] {
		v.Rows = append(v.Rows, s.reportRow(rep, now, quiet))
	}
	v.OpenOnly = f.group == "open"
	v.CanUpdate = v.Synced && s.Poller != nil

	// The filter rail. Status is one choice, Open by default; the rest
	// take several.
	status := q.Get("status")
	if status == "" && f.review.applied() {
		status = "all"
	}
	for _, g := range reportGroups[:4] {
		n := count("status", func(rep store.MyReport) bool { return inReportGroup(rep, g.Key, now, quiet) })
		v.ReviewTabs = append(v.ReviewTabs, reportStatusTab{Key: g.Key, Label: g.Label, Title: g.Title, URL: lq.with("status", g.Key), Count: n, On: status == g.Key})
	}
	openURL := lq.with("status", "")
	if f.review.applied() {
		openURL = lq.with("status", "open")
	}
	openCount := count("status", func(rep store.MyReport) bool { return inReportGroup(rep, "open", now, quiet) })
	statusOpts := []railOption{lq.fallback("Open", "Not decided yet, or valid and waiting for a fix (the default)", "status",
		status == "" || status == "open", openCount, true)}
	statusOpts[0].URL = openURL
	v.StatusTabs = []reportStatusTab{{
		Key:   "open",
		Label: "Open",
		Title: "Not decided yet, or valid and waiting for a fix (the default)",
		URL:   openURL,
		Count: openCount,
		On:    status == "" || status == "open",
	}}
	allCount := count("status", func(store.MyReport) bool { return true })
	v.StatusTabs = append(v.StatusTabs, reportStatusTab{
		Key:   "all",
		Label: "All",
		Title: "Every report, open or not",
		URL:   lq.with("status", "all"),
		Count: allCount,
		On:    status == "all",
	})
	for _, g := range reportGroups {
		if g.View || g.Key == "open" {
			continue
		}
		n := count("status", func(rep store.MyReport) bool { return inReportGroup(rep, g.Key, now, quiet) })
		statusOpts = append(statusOpts, lq.option(g.Label, g.Title, "status", g.Key, n, true))
		v.StatusTabs = append(v.StatusTabs, reportStatusTab{
			Key:   g.Key,
			Label: g.Label,
			Title: g.Title,
			URL:   lq.with("status", g.Key),
			Count: n,
			On:    status == g.Key,
		})
	}
	statusOpts = append(statusOpts, lq.option("All", "Every report, open or not", "status", "all",
		allCount, true))

	if len(all) > 0 {
		v.Dist, v.PlatformCounts = buildReportSummary(all)
	}

	var stateOpts []railOption
	stateKeys := make([]string, len(reports.States))
	for i, st := range reports.States {
		stateKeys[i] = st.Key
	}
	for _, st := range reports.States {
		if n := count("state", func(rep store.MyReport) bool { return rep.State == st.Key }); n > 0 || slices.Contains(f.states, st.Key) {
			stateOpts = append(stateOpts, multiOption(lq, st.Label, reports.StateHint(st.Key), "state", st.Key, f.states, stateKeys, n))
		}
	}
	plats := reportPlatforms(all)
	var platOpts []railOption
	for _, p := range plats {
		o := multiOption(lq, platformLabel(p), "", "platform", p, f.platforms, plats,
			count("platform", func(rep store.MyReport) bool { return rep.Platform == p }))
		o.Platform = p
		platOpts = append(platOpts, o)
	}
	sevList := append(reports.Severities[:len(reports.Severities):len(reports.Severities)], struct{ Key, Label string }{"unrated", "Unrated"})
	sevKeys := make([]string, len(sevList))
	for i, sv := range sevList {
		sevKeys[i] = sv.Key
	}
	var sevOpts []railOption
	for _, sv := range sevList {
		key := sv.Key
		n := count("severity", func(rep store.MyReport) bool {
			sev := effectiveSeverity(rep)
			return sev == key || (key == "unrated" && sev == "")
		})
		if n > 0 || slices.Contains(f.sevs, key) {
			sevOpts = append(sevOpts, multiOption(lq, sv.Label, "", "severity", key, f.sevs, sevKeys, n))
		}
	}
	var yearKeys []string
	for _, y := range reportYears(all, s.shownZone()) {
		yearKeys = append(yearKeys, strconv.Itoa(y))
	}
	var yearOpts []railOption
	for _, ys := range yearKeys {
		yearOpts = append(yearOpts, multiOption(lq, ys, "Submitted in "+ys, "year", ys, f.years, yearKeys,
			count("year", func(rep store.MyReport) bool { return strconv.Itoa(rep.SubmittedAt.In(s.shownZone()).Year()) == ys })))
	}
	groups := []railGroup{{Title: "Status", Options: statusOpts}, {Title: "Platform", Options: platOpts},
		{Title: "State", Options: stateOpts}, {Title: "Severity", Options: sevOpts}, {Title: "Submitted", Options: yearOpts}}
	v.RailView = railView{Path: "/reports", Search: q.Get("q"), Placeholder: "Title or program", Label: "Search your reports",
		Hidden: hiddenParams(q, "q", "page"), Views: newMyViews("/reports", reportViewKeys, reportColumns.Name),
		Groups: append([]railGroup{reportViewGroup(q)}, groups...)}
	// Each filter on is a pill that drops it (a view's status too).
	if g := reportGroupOf(status); g != nil && g.View && !v.Workbench {
		v.Pills = append(v.Pills, pill{Label: g.Label, URL: lq.with("status", "")})
	}
	for _, p := range lq.pills(groups) {
		if !p.Search {
			v.Pills = append(v.Pills, p)
		}
	}
	for _, k := range []string{"updated_since", "last_activity_since", "reopened", "needs_retest"} {
		if q.Get(k) != "" {
			v.Pills = append(v.Pills, pill{Label: k + " = " + q.Get(k), URL: lq.with(k, ""), Search: true})
		}
	}
	if f.program != 0 {
		label := "program"
		for _, rep := range all {
			if rep.ProgramID != nil && *rep.ProgramID == f.program {
				label = rep.ProgramName
				break
			}
		}
		v.Pills = append(v.Pills, pill{Label: label, URL: lq.with("program", "")})
	}
	if q.Get("q") != "" {
		v.Pills = append(v.Pills, pill{Label: "“" + q.Get("q") + "”", URL: lq.with("q", ""), Search: true})
	}
	v.ClearURL = "/reports"
	if v.Workbench {
		v.ClearURL = "/reports?status=" + status
	} else if q.Get("q") != "" {
		v.ClearURL += "?" + url.Values{"q": {q.Get("q")}}.Encode()
	}
	s.render(w, r, http.StatusOK, "reports", pageData{Title: "Reports", Nav: "reports", Data: v})
}

// effectiveSeverity returns the severity shown and filtered on: the current
// rating, or the submitted rating while the report is undecided and triage has
// not cleared it.
func effectiveSeverity(rep store.MyReport) string {
	if rep.Severity != "" {
		return rep.Severity
	}
	if !rep.SeverityChanged && !reports.Decided(rep.State) {
		return rep.SubmittedSeverity
	}
	return ""
}

func (s *server) reportRow(rep store.MyReport, now time.Time, quiet time.Duration) reportRow {
	row := reportRow{MyReport: rep, StateLabel: reports.PlatformLabel(rep.Platform, rep.State, rep.RawState), StateClass: reports.Class(rep.State),
		Earned: reports.ReportEarned(rep), NeedsYou: reports.NeedsYou(rep, now), Stale: reports.Stale(rep, now, quiet),
		Quiet: reports.Quiet(rep, now), Decided: reports.Decided(rep.State), Agreement: reports.AgreementOf(rep)}
	if rep.ProgramID != nil {
		row.Program = store.ProgramRef{ID: *rep.ProgramID, Platform: rep.Platform, Handle: rep.ProgramHandle, Name: rep.ProgramName,
			Private: rep.ProgramPrivate}
	}
	if row.ProgramName == "" {
		row.ProgramName = rep.ProgramHandle
	}
	return row
}

// sortReports orders the list by a column, by default the latest activity
// first; ties newest first.
func sortReports(rs []store.MyReport, key string, reverse bool) {
	earned := func(r store.MyReport) float64 {
		t := 0.0
		for _, p := range r.Payments {
			t += p.Amount // mixed currencies only order roughly; they aren't added up anywhere shown
		}
		return t
	}
	last := func(r store.MyReport) time.Time {
		if r.LastActivityAt != nil {
			return *r.LastActivityAt
		}
		return r.SubmittedAt
	}
	by := map[string]func(a, b store.MyReport) int{
		"submitted": func(a, b store.MyReport) int { return b.SubmittedAt.Compare(a.SubmittedAt) },
		"activity":  func(a, b store.MyReport) int { return last(b).Compare(last(a)) },
		"bounty":    func(a, b store.MyReport) int { return cmp.Compare(earned(b), earned(a)) },
		"severity": func(a, b store.MyReport) int {
			return cmp.Compare(reports.SeverityRank(effectiveSeverity(b)), reports.SeverityRank(effectiveSeverity(a)))
		},
		"program": func(a, b store.MyReport) int {
			return strings.Compare(strings.ToLower(a.ProgramName), strings.ToLower(b.ProgramName))
		},
		"state": func(a, b store.MyReport) int { return cmp.Compare(stateOrder(a.State), stateOrder(b.State)) },
	}
	f, ok := by[key]
	if !ok {
		f = by["activity"]
	}
	slices.SortStableFunc(rs, func(a, b store.MyReport) int {
		c := f(a, b)
		if reverse {
			c = -c
		}
		if c == 0 {
			c = b.SubmittedAt.Compare(a.SubmittedAt)
		}
		return c
	})
}

func stateOrder(s string) int {
	for i, st := range reports.States {
		if st.Key == s {
			return i
		}
	}
	return len(reports.States)
}

func reportPlatforms(rs []store.MyReport) []string {
	var out []string
	for _, r := range rs {
		if !slices.Contains(out, r.Platform) {
			out = append(out, r.Platform)
		}
	}
	slices.Sort(out)
	return out
}

func reportYears(rs []store.MyReport, zone *time.Location) []int {
	var out []int
	for _, r := range rs {
		if y := r.SubmittedAt.In(zone).Year(); !slices.Contains(out, y) {
			out = append(out, y)
		}
	}
	slices.Sort(out)
	slices.Reverse(out)
	return out
}

// hiddenParams are the query's parameters except skip, for a form that
// keeps them.
func hiddenParams(q url.Values, skip ...string) []param {
	var out []param
	for _, k := range slices.Sorted(maps.Keys(q)) {
		if slices.Contains(skip, k) {
			continue
		}
		for _, v := range q[k] {
			if v != "" {
				out = append(out, param{k, v})
			}
		}
	}
	return out
}

// quietAfter is how long an undecided report can go without a word from
// the program before it's gone quiet: Settings › Reports, else the default.
func (s *server) quietAfter(ctx context.Context) (int, time.Duration) {
	days, err := s.Store.ReportQuietDays(ctx, reports.DefaultQuietDays)
	if err != nil {
		days = reports.DefaultQuietDays
	}
	return days, time.Duration(days) * 24 * time.Hour
}

// buildReportSummary partitions all stored reports into Valid, Open (undecided),
// Duplicate and Rejected for the distribution bar, plus per-platform counts.
func buildReportSummary(all []store.MyReport) ([]reportDistPart, []reportPlatformCount) {
	var validN, openN, dupN, rejectedN int
	var rejectedStates []string
	platMap := map[string]int{}
	for _, rep := range all {
		platMap[rep.Platform]++
		switch {
		case reports.Valid(rep.State):
			validN++
		case reports.Open(rep.State):
			openN++
		case rep.State == platform.ReportDuplicate:
			dupN++
		default:
			rejectedN++
			if rep.State != "" && !slices.Contains(rejectedStates, rep.State) {
				rejectedStates = append(rejectedStates, rep.State)
			}
		}
	}
	slices.Sort(rejectedStates)
	rejectedURL := "/reports?status=closed"
	if len(rejectedStates) > 0 {
		rejectedURL = "/reports?status=all&state=" + url.QueryEscape(strings.Join(rejectedStates, ","))
	}
	parts := []reportDistPart{
		{Key: "valid", Label: "Valid", Class: "bc-valid", Sw: "valid", URL: "/reports?status=valid", Count: validN},
		{Key: "open", Label: "Open", Class: "bc-open", Sw: "open", URL: "/reports?status=all&state=new%2Ctriaged", Count: openN},
		{Key: "dup", Label: "Duplicate", Class: "bc-dup", Sw: "dup", URL: "/reports?status=all&state=duplicate", Count: dupN},
		{Key: "rejected", Label: "Rejected", Class: "bc-rejected", Sw: "rejected", URL: rejectedURL, Count: rejectedN},
	}
	total := float64(len(all))
	x := 0.0
	lastNonZero := -1
	for i := range parts {
		if parts[i].Count > 0 {
			lastNonZero = i
		}
	}
	for i := range parts {
		if parts[i].Count == 0 {
			continue
		}
		w := 100 * float64(parts[i].Count) / total
		parts[i].X = round1(x)
		if i == lastNonZero {
			parts[i].W = round1(math.Max(100-parts[i].X, 0.4))
		} else {
			parts[i].W = round1(math.Max(w-0.3, 0.4))
		}
		x += w
	}
	plats := make([]reportPlatformCount, 0, len(platMap))
	for k, n := range platMap {
		plats = append(plats, reportPlatformCount{Key: k, Count: n})
	}
	slices.SortFunc(plats, func(a, b reportPlatformCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Key, b.Key))
	})
	return parts, plats
}

// updateReports (Update all) checks the platforms of the reports in the
// posted view for changes now: a reports run (mode reports) of each, in
// the background. A platform being polled is left to its poll.
func (s *server) updateReports(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	q := url.Values{}
	for k, vs := range r.PostForm {
		if k != "msg" && k != "err" && k != "page" {
			q[k] = vs
		}
	}
	back := func(flash string) {
		u := "/reports?"
		if len(q) > 0 {
			u += q.Encode() + "&"
		}
		http.Redirect(w, r, u+flash, http.StatusSeeOther)
	}
	all, err := s.Store.MyReports(ctx, store.ReportFilter{})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	now := s.Store.Now()
	_, quiet := s.quietAfter(ctx)
	f := reportQueryFrom(q, "open", s.shownZone(), now, quiet)
	var plats []string
	for _, rep := range all {
		if rep.Source == store.ReportFromPlatform && f.match(rep, "") && !slices.Contains(plats, rep.Platform) {
			plats = append(plats, rep.Platform)
		}
	}
	if len(plats) == 0 {
		back("err=reports-none")
		return
	}
	slices.Sort(plats)
	started, busy := 0, 0
	for _, p := range plats {
		switch s.startPoll(p, "reports") {
		case "msg=poll-started":
			started++
		case "err=poll-running":
			busy++
		}
	}
	switch {
	case started > 0 && busy > 0:
		back("msg=reports-updating-some")
	case started > 0:
		back("msg=reports-updating")
	case busy > 0:
		back("err=reports-busy")
	default:
		back("err=poll-unknown")
	}
}
