package web

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// reportGroups are the values ?status= takes. The rail's Status filter
// lists the ones not marked View; those are the built-in views'
// (reportViews).
var reportGroups = []struct {
	Key, Label, Title string
	View              bool
}{
	{"needs_retest", "Pending retests", "Reports awaiting review or a retest result", true},
	{"reopened", "Report reopenings", "Confirmed state changes and requests for more information", true},
	{"reopened_then_rejected", "Rejected again", "Reopened reports with a later rejection", true},
	{"retested", "Retest history", "Reports with a recorded retest", true},
	{"post_closure_activity", "After closure", "Activity without a confirmed reopening", true},
	{"open", "Open", "Not decided yet, or valid and waiting for a fix", false},
	{"you", "Needs you", "The program is waiting on you", true},
	{"stale", "Gone quiet", "Not decided yet, and no word from the program for a while (Settings › Reports sets how long)", true},
	{"unpaid", "Awaiting bounty", "Valid, with nothing paid yet", true},
	{"valid", "Valid", "Accepted, resolved, or valid but not to be fixed", false},
	{"duplicate", "Duplicate", "Closed as a duplicate of an earlier report", false},
	{"closed", "Closed", "Decided and not open", false},
	{"paid", "Paid", "Earned a bounty, bonus or retest", false},
}

// reportGroupOf is the status value's group, or nil.
func reportGroupOf(key string) *struct {
	Key, Label, Title string
	View              bool
} {
	for i := range reportGroups {
		if reportGroups[i].Key == key {
			return &reportGroups[i]
		}
	}
	return nil
}

func inReportGroup(r store.MyReport, group string, now time.Time, quiet time.Duration) bool {
	switch group {
	case "needs_retest":
		return r.NeedsRetest()
	case "reopened":
		return r.Reopened()
	case "reopened_then_rejected":
		return r.ReopenedThenRejected()
	case "retested":
		return r.HasRetest
	case "post_closure_activity":
		return r.PostClosureAt != nil
	case "open":
		return reports.Open(r.State) && r.GoneAt == nil
	case "you":
		return reports.NeedsYou(r, now)
	case "stale":
		return reports.Stale(r, now, quiet)
	case "valid":
		return reports.Valid(r.State)
	case "duplicate":
		return r.State == platform.ReportDuplicate
	case "closed":
		return !reports.Open(r.State)
	case "paid":
		return len(r.Payments) > 0
	case "unpaid":
		return reports.Valid(r.State) && len(r.Payments) == 0 && r.GoneAt == nil
	}
	return true
}

// reportQuery is the Reports list's filters, as its query gives them;
// the page, its CSV and the API read them alike. Platform, state,
// severity and year take several values, comma-separated; status one.
type reportQuery struct {
	review                         reviewFilters
	group                          string
	platforms, states, sevs, years []string
	search                         string
	program                        int64 // a program page's "All" link
	zone                           *time.Location
	now                            time.Time
	quiet                          time.Duration // gone quiet after
}

// reportQueryFrom reads the filters; status falls back to def ("open" on
// the page, "" (all) in the API), and "all" is every report.
func reportQueryFrom(q url.Values, def string, zone *time.Location, now time.Time, quiet time.Duration) reportQuery {
	f := reportQuery{review: parseReviewFilters(q, now), group: q.Get("status"), platforms: listParam(q, "platform"), states: listParam(q, "state"),
		sevs: listParam(q, "severity"), years: listParam(q, "year"), search: strings.ToLower(strings.TrimSpace(q.Get("q"))),
		zone: zone, now: now, quiet: quiet}
	if f.group == "" && !f.review.applied() {
		f.group = def
	}
	if f.group == "all" {
		f.group = ""
	}
	f.program, _ = strconv.ParseInt(q.Get("program"), 10, 64)
	return f
}

// listParam reads a comma-separated parameter.
func listParam(q url.Values, key string) []string {
	var out []string
	for _, v := range strings.Split(q.Get(key), ",") {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// match reports whether rep passes every filter but skip's (a rail
// group counts its choices without its own filter).
func (f reportQuery) match(rep store.MyReport, skip string) bool {
	sev := effectiveSeverity(rep)
	if sev == "" {
		sev = "unrated"
	}
	switch {
	case !f.review.match(rep):
	case f.program != 0 && (rep.ProgramID == nil || *rep.ProgramID != f.program):
	case skip != "status" && f.group != "" && !inReportGroup(rep, f.group, f.now, f.quiet):
	case skip != "platform" && len(f.platforms) > 0 && !slices.Contains(f.platforms, rep.Platform):
	case skip != "state" && len(f.states) > 0 && !slices.Contains(f.states, rep.State):
	case skip != "severity" && len(f.sevs) > 0 && !slices.Contains(f.sevs, sev):
	case skip != "year" && len(f.years) > 0 && !slices.Contains(f.years, strconv.Itoa(rep.SubmittedAt.In(f.zone).Year())):
	case f.search != "" && !strings.Contains(strings.ToLower(rep.Title+" "+rep.ProgramName+" "+rep.ProgramHandle), f.search):
	default:
		return true
	}
	return false
}

// multiOption is a choice among several of key's values: it turns itself
// on or off, keeping the others chosen (in order, so a list has one
// address).
func multiOption(lq listQuery, label, title, key, value string, chosen, order []string, count int) railOption {
	on := slices.Contains(chosen, value)
	var next []string
	for _, v := range order {
		if v == value && !on || v != value && slices.Contains(chosen, v) {
			next = append(next, v)
		}
	}
	return railOption{Label: label, Title: title, Count: count, Counted: true, On: on, URL: lq.with(key, strings.Join(next, ","))}
}

type reviewFilters struct {
	reason                string
	reopened, needsRetest *bool
	updated, active       time.Time
	err                   error
}

func reviewTime(v string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if days, ok := strings.CutSuffix(v, "d"); ok {
		if n, err := strconv.ParseUint(days, 10, 16); err == nil {
			return now.Add(-time.Duration(n) * 24 * time.Hour), nil
		}
	} else if d, err := time.ParseDuration(v); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	return time.Time{}, errors.New("expected RFC 3339 or a non-negative duration such as 24h or 7d")
}

func parseReviewFilters(q url.Values, now time.Time) reviewFilters {
	f := reviewFilters{reason: strings.ToLower(strings.TrimSpace(q.Get("rejection_reason")))}
	for _, k := range []string{"updated_since", "last_activity_since", "reopened", "needs_retest", "rejection_reason"} {
		if !q.Has(k) {
			continue
		}
		v := strings.TrimSpace(q.Get(k))
		if len(q[k]) != 1 || (v == "" && k != "rejection_reason") || len(v) > 1024 {
			f.err = errors.New("expected one valid " + k)
			break
		}
		switch k {
		case "updated_since":
			f.updated, f.err = reviewTime(v, now)
		case "last_activity_since":
			f.active, f.err = reviewTime(v, now)
		case "reopened", "needs_retest":
			val := v == "true" || v == "1"
			if !val && v != "false" && v != "0" {
				f.err = errors.New(k + " must be true or false")
			}
			if k == "reopened" {
				f.reopened = &val
			} else {
				f.needsRetest = &val
			}
		}
		if f.err != nil {
			break
		}
	}
	return f
}
func (f reviewFilters) applied() bool {
	return f.reason != "" || f.reopened != nil || f.needsRetest != nil || !f.updated.IsZero() || !f.active.IsZero()
}
func (f reviewFilters) match(r store.MyReport) bool {
	return f.err == nil &&
		(f.reason == "" || strings.Contains(strings.ToLower(r.RejectionCategory+" "+r.RejectionReason), f.reason)) &&
		(f.reopened == nil || r.Reopened() == *f.reopened) && (f.needsRetest == nil || r.NeedsRetest() == *f.needsRetest) &&
		(f.updated.IsZero() || !r.UpdatedAt.Before(f.updated)) &&
		(f.active.IsZero() || r.LastActivityAt != nil && !r.LastActivityAt.Before(f.active))
}

func (v reportsView) ReasonParams() []param {
	return v.Query.hidden("rejection_reason", "page", "err", "msg")
}
func (v reportsView) ReasonStatus() string {
	if v.Query.query.Get("status") == "" {
		return "all"
	}
	return ""
}
func (v reportsView) ClearReason() string { return v.Query.with("rejection_reason", "") }

func (r reportRow) ShowLatestDecision() bool {
	at := r.LastDecisionAt
	return at != nil && (r.FirstRejectedAt == nil || !at.Equal(*r.FirstRejectedAt)) && (r.RejectedAgainAt == nil || !at.Equal(*r.RejectedAgainAt))
}

func isReviewGroup(key string) bool {
	switch key {
	case "needs_retest", "reopened", "reopened_then_rejected", "retested", "post_closure_activity":
		return true
	}
	return false
}
