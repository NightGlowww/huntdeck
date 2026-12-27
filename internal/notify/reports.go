package notify

import (
	"net/url"
	"strconv"

	"github.com/mdpsec/huntdeck/internal/humanize"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Notifications about the user's own reports: syncs keep what they find
// new (store.ReportNotice) and the notifier queues them like a poll's
// changes, one event a notice. They go only to the channels that choose
// these kinds, and only the platform filter applies: a channel's program
// filters (bounty, private, tags) are for programs to hunt, not the
// user's own reports.

// Report is metadata for a delivery. Never include a write-up or comment body.
type Report struct {
	ID            int64    `json:"id"`
	Title         string   `json:"title"`
	URL           string   `json:"url,omitempty"` // on the platform
	State         string   `json:"state"`
	PlatformState string   `json:"platform_state,omitempty"` // the platform's name for it
	Severity      string   `json:"severity,omitempty"`
	ProgramName   string   `json:"program_name"`
	ProgramHandle string   `json:"program_handle,omitempty"`
	Private       bool     `json:"private"`
	Amount        *float64 `json:"amount,omitempty"` // a bounty's
	Currency      string   `json:"currency,omitempty"`
	NewComments   int      `json:"new_comments,omitempty"` // how many a comment event is about
	Automated     bool     `json:"automated,omitempty"`    // they're a bot's
	HuntDeckURL   string   `json:"huntdeck_url,omitempty"` // set when sent, if the address is known
}

// FromReportNotices turns news on the user's reports into events, one a
// notice.
func FromReportNotices(ns []store.ReportNotice) []Event {
	out := make([]Event, 0, len(ns))
	for _, n := range ns {
		r := n.Report
		if r.ID == 0 { // deleted since
			continue
		}
		name := r.ProgramName
		if name == "" {
			name = r.ProgramHandle
		}
		e := Event{At: n.OccurredAt, Platform: r.Platform, Old: n.From, New: n.To,
			Report: &Report{ID: r.ID, Title: r.Title, URL: r.URL, State: r.State, PlatformState: r.RawState, Severity: r.Severity, ProgramName: name,
				ProgramHandle: r.ProgramHandle, Private: r.ProgramPrivate}}
		switch n.Kind {
		case store.ReportChangeState:
			e.Kind = EventReportState
			// As it was when it changed: it may have moved on since.
			e.Report.State, e.Report.PlatformState = n.To, n.ToRaw
			e.Detail = reports.PlatformLabel(r.Platform, n.From, n.FromRaw) + " → " + reports.PlatformLabel(r.Platform, n.To, n.ToRaw)
		case store.ReportChangeSeverity:
			e.Kind = EventReportSeverity
			e.Detail = severityLabel(n.From) + " → " + severityLabel(n.To)
		case store.ReportChangeBounty:
			e.Kind = EventReportBounty
			e.Report.Amount, e.Report.Currency = n.Amount, n.Currency
			what := map[string]string{"bonus": "Bonus", "retest": "Retest"}[n.To]
			if what == "" {
				what = "Bounty"
			}
			if n.Amount != nil {
				e.Detail = what + " of " + humanize.MoneyFull(*n.Amount, n.Currency)
			} else {
				e.Detail = what + " awarded"
			}
		case store.ReportChangeWaiting:
			e.Kind = EventReportWaiting
			e.Detail = "The program is waiting on your reply"
		case store.ReportChangeComment, store.ReportChangeBotComment:
			e.Kind = EventReportComment
			if n.CommentAt != nil {
				e.At = *n.CommentAt
			}
			e.Report.NewComments, e.Report.Automated = n.Comments, n.Kind == store.ReportChangeBotComment
			e.Detail = commentDetail(e.Report)
		case store.ReportChangeNew:
			e.Kind = EventReportNew
			e.Detail = "Submitted " + r.SubmittedAt.UTC().Format("2 Jan 2006") + " · " + reports.PlatformLabel(r.Platform, n.To, n.ToRaw)
		default:
			continue
		}
		out = append(out, e)
	}
	return out
}

// commentDetail identifies the source and count without including the text.
func commentDetail(r *Report) string {
	s := "The program commented"
	if r.Automated {
		s = "A bot commented"
	}
	if r.NewComments > 1 {
		s += " " + strconv.Itoa(r.NewComments) + " times"
	}
	return s
}

func severityLabel(s string) string {
	for _, sv := range reports.Severities {
		if sv.Key == s {
			return sv.Label
		}
	}
	return "Unrated"
}

// reportURL is where a message links a report: its page in HuntDeck when
// the address is known, else the platform's.
func (r renderer) reportURL(rep *Report) string {
	if r.base != "" {
		return r.base + "/reports/" + url.PathEscape(strconv.FormatInt(rep.ID, 10))
	}
	return rep.URL
}

// reportLine is a report event's second line: the program, then the
// report's title, linked.
func (r renderer) reportLine(rep *Report) string {
	st := r.st
	title := st.esc(truncate(rep.Title, 200))
	if u := r.reportURL(rep); u != "" {
		title = st.link(title, u)
	}
	line := st.bold(st.esc(rep.ProgramName)) + " · " + title
	if rep.Private {
		line = st.bold(st.esc(rep.ProgramName)) + st.esc(" (private)") + " · " + title
	}
	return line
}
