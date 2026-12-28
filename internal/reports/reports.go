// Package reports works out what the user's own reports mean: which are
// open, valid or decided, which need the user, which have gone quiet, what
// they earned, and the Analytics page's numbers. It reads stored reports
// (store.MyReport) and does no SQL or I/O of its own.
package reports

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// DefaultQuietDays is how many days an undecided report can go without a
// word from the program before it's flagged as gone quiet, unless
// Settings › Reports says otherwise (store.ReportQuietDays).
const DefaultQuietDays = 14

// States in the order lists and charts show them, with their labels.
var States = []struct{ Key, Label string }{
	{platform.ReportNew, "New"},
	{platform.ReportTriaged, "Triaged"},
	{platform.ReportAccepted, "Accepted"},
	{platform.ReportResolved, "Resolved"},
	{platform.ReportAcceptedRisk, "Won't fix"},
	{platform.ReportDuplicate, "Duplicate"},
	{platform.ReportInformative, "Informative"},
	{platform.ReportNotApplicable, "Not applicable"},
	{platform.ReportOutOfScope, "Out of scope"},
	{platform.ReportSpam, "Spam"},
}

// Label is a state's name as pages show it.
func Label(state string) string {
	for _, s := range States {
		if s.Key == state {
			return s.Label
		}
	}
	return state
}

// hackerOneStates are HackerOne's states whose names differ from those of
// the shared states they count as: its "Triaged" is the program accepting a
// report, a step after the platform's triage passed it on.
var hackerOneStates = []struct{ raw, state, label string }{
	{"pending-program-review", platform.ReportTriaged, "Pending program review"},
	{"triaged", platform.ReportAccepted, "Triaged"},
	{"needs-more-info", platform.ReportNew, "Needs more info"},
	{"retesting", platform.ReportResolved, "Retesting"},
}

// PlatformLabel is a report's state as its platform names it, so it reads
// here as it does there; raw is the platform's own state. A state set by
// hand (raw is empty, or counts as another state) has the shared name.
func PlatformLabel(platformName, state, raw string) string {
	if platformName == "gobugfree" && strings.EqualFold(raw, "rejected") && state == platform.ReportNotApplicable {
		return "Rejected"
	}
	if platformName == "hackerone" {
		for _, s := range hackerOneStates {
			if s.raw == raw && s.state == state {
				return s.label
			}
		}
	}
	return Label(state)
}

// OriginalLabel is the state of the report r duplicates as the platform
// names it, "" when it isn't known. Only its shared state is kept, so a
// HackerOne one needing more info reads New and one in a retest Resolved.
func OriginalLabel(r store.MyReport) string {
	if r.Original == nil || r.Original.State == "" {
		return ""
	}
	raw := map[string]string{platform.ReportTriaged: "pending-program-review", platform.ReportAccepted: "triaged"}[r.Original.State]
	return PlatformLabel(r.Platform, r.Original.State, raw)
}

// StateHint says what a shared state means where a platform names it
// otherwise, for the state filter.
func StateHint(state string) string {
	switch state {
	case platform.ReportTriaged:
		return "The platform's triage passed it to the program (HackerOne: Pending program review)"
	case platform.ReportAccepted:
		return "Valid, not fixed yet (HackerOne: Triaged)"
	}
	return ""
}

// Class is a state's chip class: open ones neutral, valid ones good,
// duplicates and informative ones a warning, the rest bad.
func Class(state string) string {
	switch {
	case Open(state):
		return "open"
	case Valid(state):
		return "valid"
	case state == platform.ReportDuplicate, state == platform.ReportInformative:
		return "dup"
	}
	return "rejected"
}

// Open reports whether nobody has decided the report yet, or it's valid
// and waiting for a fix.
func Open(state string) bool {
	return state == platform.ReportNew || state == platform.ReportTriaged || state == platform.ReportAccepted
}

// Valid reports whether the program accepted the report as a real
// vulnerability: accepted, resolved, or valid but not to be fixed.
func Valid(state string) bool {
	return state == platform.ReportAccepted || state == platform.ReportResolved || state == platform.ReportAcceptedRisk
}

// Decided reports whether the report has an outcome: anything past new and
// triaged (an accepted report is decided valid, though still open).
func Decided(state string) bool {
	return state != platform.ReportNew && state != platform.ReportTriaged && state != ""
}

// Quiet reports whether the user put the report out of mind: muted, or
// snoozed until later than now.
func Quiet(r store.MyReport, now time.Time) bool {
	return r.Muted || (r.SnoozedUntil != nil && r.SnoozedUntil.After(now))
}

// NeedsYou reports whether the program is waiting on the user.
func NeedsYou(r store.MyReport, now time.Time) bool {
	return Open(r.State) && r.WaitingOn == "you" && r.GoneAt == nil && !Quiet(r, now)
}

// Stale reports whether an undecided report (new or triaged) has had no
// word from the program for after, counting from submission when it
// never had one. Accepted reports waiting for a fix are left alone: that
// takes months as a matter of course.
func Stale(r store.MyReport, now time.Time, after time.Duration) bool {
	if Decided(r.State) || r.GoneAt != nil || Quiet(r, now) || r.Source == store.ReportByHand {
		return false
	}
	last := r.SubmittedAt
	if r.LastProgramAt != nil && r.LastProgramAt.After(last) {
		last = *r.LastProgramAt
	}
	return now.Sub(last) >= after
}

// InUSD returns the reports with each payment in another currency shown
// in US dollars at its award day's rate, keeping what was paid in
// OrigAmount and OrigCurrency; payments without a rate stay as they are.
// converted says whether any was converted.
func InUSD(rs []store.MyReport) (out []store.MyReport, converted bool) {
	out = make([]store.MyReport, len(rs))
	for i, r := range rs {
		if len(r.Payments) > 0 {
			ps := make([]store.MyPayment, len(r.Payments))
			for j, p := range r.Payments {
				if p.USD != nil && p.Currency != "USD" {
					p.OrigAmount, p.OrigCurrency = p.Amount, p.Currency
					p.Amount, p.Currency = *p.USD, "USD"
					converted = true
				}
				ps[j] = p
			}
			r.Payments = ps
		}
		out[i] = r
	}
	return out, converted
}

// Amount is money in one currency.
type Amount struct {
	Currency string
	Value    float64
}

// Earned totals payments by currency, largest first; keep, if set, picks
// the payments counted.
func Earned(rs []store.MyReport, keep func(store.MyPayment) bool) []Amount {
	by := map[string]float64{}
	for _, r := range rs {
		for _, p := range r.Payments {
			if keep == nil || keep(p) {
				by[p.Currency] += p.Amount
			}
		}
	}
	return amounts(by)
}

func amounts(by map[string]float64) []Amount {
	out := make([]Amount, 0, len(by))
	for c, v := range by {
		if v != 0 {
			out = append(out, Amount{c, v})
		}
	}
	slices.SortFunc(out, func(a, b Amount) int {
		if c := cmp.Compare(b.Value, a.Value); c != 0 {
			return c
		}
		return strings.Compare(a.Currency, b.Currency)
	})
	return out
}

// ReportEarned is one report's payments by currency.
func ReportEarned(r store.MyReport) []Amount {
	return Earned([]store.MyReport{r}, nil)
}

// Severities in order, most severe first, with their labels.
var Severities = []struct{ Key, Label string }{
	{platform.SeverityCritical, "Critical"},
	{platform.SeverityHigh, "High"},
	{platform.SeverityMedium, "Medium"},
	{platform.SeverityLow, "Low"},
	{platform.SeverityNone, "None"},
}

// SeverityRank orders severities: critical 5 down to none 1, unrated 0.
func SeverityRank(s string) int {
	for i, v := range Severities {
		if v.Key == s {
			return len(Severities) - i
		}
	}
	return 0
}

// NotRated reports whether a report closed in a state that isn't a rating
// of its severity: not applicable, out of scope or spam. Whatever severity
// such a report still shows, it says nothing about how triage rated it.
func NotRated(state string) bool {
	return state == platform.ReportNotApplicable || state == platform.ReportOutOfScope || state == platform.ReportSpam
}

// AgreementOf is how triage treated the severity a report was submitted
// with: "match", "upgraded", "downgraded", "changed" (the platform doesn't
// say from what) or "" (not known).
//
// A report closed as informative counts as rated None, whatever severity
// it still shows: triage found no security impact, so a report submitted
// at any severity above None was lowered. Not applicable and out of scope
// aren't ratings: those are "" whatever severity they still show
// (NotRated).
func AgreementOf(r store.MyReport) string {
	if NotRated(r.State) {
		return ""
	}
	sub, cur := SeverityRank(r.SubmittedSeverity), SeverityRank(r.Severity)
	if r.State == platform.ReportInformative {
		cur = SeverityRank(platform.SeverityNone)
	}
	switch {
	case r.SubmittedSeverity == "" && r.SeverityChanged:
		return "changed"
	case sub == 0 || cur == 0:
		return ""
	case cur > sub:
		return "upgraded"
	case cur < sub:
		return "downgraded"
	}
	return "match"
}
