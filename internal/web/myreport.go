package web

import (
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mdpsec/huntdeck/internal/humanize"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/reports"
	"github.com/mdpsec/huntdeck/internal/store"
)

// One of the user's reports (/reports/{id}): its milestones, replies,
// timeline, payments and details, with sync, snooze, mute and edit.
// Private, like the list.

type reportStep struct {
	Label   string
	At      *time.Time
	After   string // time since submission
	Reached bool
}

type reportEventView struct {
	Attachments []platform.ReportAttachment
	Index       int
	At          time.Time
	Kind        string
	Label       string
	LabelKey    string
	Arg1        string
	Arg2        string
	ArgCount    int
	Class       string
	Author      string
	AuthorRole  string
	RoleLabel   string
	RoleClass   string
	Initial     string
	Body        string
	BodyHTML    template.HTML
	HasBody     bool
	IsComment   bool
	IsRich      bool
	IsStatus    bool
	IsLong      bool
	ExternalID  string
}

// Some platforms attach a public reply to a status transition. It
// belongs in both filters, unlike an automated assignment or system note.
func (e reportEventView) IsReply() bool {
	return e.IsComment || e.HasBody && e.Kind == platform.EventState
}

type reportView struct {
	ReviewZone string
	Rejections []store.ReportRejection
	Retests    []store.ReportRetest
	reportRow
	CanSync         bool
	DetailSynced    bool
	SyncBodyEnabled bool
	HasWriteup      bool
	WriteupLong     bool
	BodyHTML        template.HTML
	PoCHTML         template.HTML
	ImpactHTML      template.HTML
	WriteupCopyText string
	BodySyncedAt    *time.Time
	Steps           []reportStep
	Events          []reportEventView
	ReplyCount      int
	StatusCount     int
	ProgramReplies  int
	YouReplies      int
	DisplayReplies  int
	EditLabels      []string
	// Snoozed is the date the report sleeps until, when it does.
	Snoozed *time.Time
}

// OriginalState names the state of the report this one duplicates.
func (v reportView) OriginalState() string {
	return reports.OriginalLabel(v.MyReport)
}

// DuplicateOfURL is where the original is: one of the user's own reports'
// page here, else the platform's page for it ("" when there's none).
func (v reportView) DuplicateOfURL() string {
	if v.OriginalID != nil {
		return "/reports/" + strconv.FormatInt(*v.OriginalID, 10)
	}
	return reports.DuplicateOfURL(v.MyReport)
}

// OriginalSeverity is the original's severity, "na" where it's unrated.
func (v reportView) OriginalSeverity() string { return reports.OriginalSeverity(v.MyReport) }

// VRTChange says how triage moved the report's Bugcrowd VRT priority.
func (v reportView) VRTChange() string { return reports.VRTChange(v.MyReport) }

// DaysBehind is how many days after its original the report came, or -1.
func (v reportView) DaysBehind() int {
	if d := reports.DaysBehind(v.MyReport); d != nil {
		return *d
	}
	return -1
}

var reportEditFieldOrder = []struct{ Key, Label string }{
	{"title", "Title"},
	{"program_name", "Program"},
	{"url", "Link"},
	{"state", "State"},
	{"severity", "Severity now"},
	{"submitted_severity", "Submitted as"},
	{"submitted_at", "Submitted"},
}

func reportID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func (s *server) myReport(w http.ResponseWriter, r *http.Request) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	rep, err := s.Store.MyReportByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if conv, _ := s.inUSD([]store.MyReport{rep}); len(conv) == 1 {
		rep = conv[0]
	}
	events, err := s.Store.MyReportEvents(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	syncBody, _ := s.Store.ReportSyncBody(r.Context())
	now := s.Store.Now()
	_, quiet := s.quietAfter(r.Context())
	v := reportView{
		reportRow: s.reportRow(rep, now, quiet), ReviewZone: s.shownZone().String(),
		CanSync:         rep.Source == store.ReportFromPlatform && s.SyncPlatformReports != nil,
		DetailSynced:    rep.DetailAt != nil,
		SyncBodyEnabled: syncBody,
		BodySyncedAt:    rep.BodySyncedAt,
	}
	v.fillWriteup(rep)
	if rep.SnoozedUntil != nil && rep.SnoozedUntil.After(now) {
		v.Snoozed = rep.SnoozedUntil
	}
	after := func(t *time.Time) string {
		if t == nil || t.Before(rep.SubmittedAt) {
			return ""
		}
		return humanize.Duration(t.Sub(rep.SubmittedAt))
	}
	submitted := rep.SubmittedAt
	v.Steps = []reportStep{
		{Label: "Submitted", At: &submitted, Reached: true},
		{Label: "First response", At: rep.FirstResponseAt, After: after(rep.FirstResponseAt), Reached: rep.FirstResponseAt != nil},
		{Label: "Passed triage", At: rep.TriagedAt, After: after(rep.TriagedAt), Reached: rep.TriagedAt != nil},
		{Label: "First bounty", At: rep.FirstBountyAt, After: after(rep.FirstBountyAt), Reached: rep.FirstBountyAt != nil},
		{Label: "Closed", At: rep.ClosedAt, After: after(rep.ClosedAt), Reached: rep.ClosedAt != nil},
	}
	v.Rejections, err = s.Store.ReportRejections(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v.Retests, err = s.Store.ReportRetests(r.Context(), id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	v.Events = reportTimeline(rep.Timeline(events), rep.Payments)
	for _, ev := range v.Events {
		if ev.IsReply() {
			v.ReplyCount++
			if ev.RoleClass == platform.EventRoleYou {
				v.YouReplies++
			} else {
				v.ProgramReplies++
			}
		}
		if ev.IsStatus {
			v.StatusCount++
		}
	}
	v.DisplayReplies = max(rep.Comments, v.ReplyCount)
	for _, ef := range reportEditFieldOrder {
		if rep.Edits[ef.Key] {
			v.EditLabels = append(v.EditLabels, ef.Label)
		}
	}
	s.render(w, r, http.StatusOK, "report", pageData{Title: rep.Title, Nav: "reports", Data: v})
}

func (v *reportView) fillWriteup(rep store.MyReport) {
	body := strings.TrimSpace(rep.Body)
	poc := strings.TrimSpace(rep.PoC)
	impact := strings.TrimSpace(rep.Impact)
	if body == "" && poc == "" && impact == "" {
		return
	}
	v.HasWriteup = true
	var copyParts []string
	if body != "" {
		v.BodyHTML = markdown(body)
		copyParts = append(copyParts, "## Description\n\n"+body)
	}
	if poc != "" {
		v.PoCHTML = markdown(poc)
		copyParts = append(copyParts, "## Proof of concept\n\n"+poc)
	}
	if impact != "" {
		v.ImpactHTML = markdown(impact)
		copyParts = append(copyParts, "## Impact\n\n"+impact)
	}
	v.WriteupCopyText = strings.Join(copyParts, "\n\n")
	rawLen := len(body) + len(poc) + len(impact)
	lineCount := strings.Count(body, "\n") + strings.Count(poc, "\n") + strings.Count(impact, "\n")
	v.WriteupLong = rawLen > 1600 || lineCount > 30
}

// reportTimeline is the report's steps with its payments among them: a
// bounty the platform's timeline already has gets its amount and currency
// (the same amount, or else the same day), and the rest (retests, bonuses,
// bounties the timeline doesn't show) are steps of their own.
func reportTimeline(events []store.MyReportEvent, pays []store.MyPayment) []reportEventView {
	out := make([]reportEventView, 0, len(events)+len(pays))
	var bounties []int // out's bounty steps not matched to a payment yet
	for _, e := range events {
		if e.Kind == platform.EventBounty {
			bounties = append(bounties, len(out))
		}
		out = append(out, eventView(e))
	}
	amountOf := func(i int) (float64, bool) {
		f, err := strconv.ParseFloat(strings.TrimSpace(events[i].To), 64)
		return f, err == nil
	}
	for _, p := range pays {
		label, key, arg := paymentLabel(p)
		if p.Kind == "bounty" {
			match := slices.IndexFunc(bounties, func(i int) bool { a, ok := amountOf(i); return ok && a == p.Amount })
			if match < 0 {
				match = slices.IndexFunc(bounties, func(i int) bool {
					return out[i].At.UTC().Format(time.DateOnly) == p.AwardedAt.UTC().Format(time.DateOnly)
				})
			}
			if match >= 0 {
				out[bounties[match]].Label = label
				out[bounties[match]].LabelKey = key
				out[bounties[match]].Arg1 = arg
				out[bounties[match]].Arg2 = ""
				out[bounties[match]].ArgCount = 1
				bounties = slices.Delete(bounties, match, match+1)
				continue
			}
		}
		out = append(out, reportEventView{
			At:       p.AwardedAt,
			Kind:     platform.EventBounty,
			Label:    label,
			LabelKey: key,
			Arg1:     arg,
			ArgCount: 1,
			Class:    "bounty",
			IsStatus: true,
		})
	}
	slices.SortStableFunc(out, func(a, b reportEventView) int { return a.At.Compare(b.At) })
	for i := range out {
		out[i].Index = i + 1
	}
	return out
}

// paymentLabel says what a payment was: "Retest paid: $150".
func paymentLabel(p store.MyPayment) (string, string, string) {
	amount := humanize.MoneyFull(p.Amount, p.Currency)
	key := "Paid: %s"
	switch p.Kind {
	case "bounty":
		key = "Bounty awarded: %s"
	case "bonus":
		key = "Bonus awarded: %s"
	case "retest":
		key = "Retest paid: %s"
	}
	return fmt.Sprintf(key, amount), key, amount
}

func eventView(e store.MyReportEvent) reportEventView {
	body := strings.TrimSpace(e.Body)
	ev := reportEventView{
		Attachments: e.Attachments,
		At:          e.At,
		Kind:        e.Kind,
		Author:      strings.TrimSpace(e.Author),
		ExternalID:  strings.TrimSpace(e.ExternalID),
		Body:        body,
		HasBody:     body != "",
		IsComment:   e.Kind == platform.EventCommentProgram || e.Kind == platform.EventCommentYou,
		IsRich:      body != "",
		IsStatus:    e.Kind != platform.EventCommentProgram && e.Kind != platform.EventCommentYou,
	}
	if ev.HasBody {
		ev.BodyHTML = markdown(ev.Body)
		ev.IsLong = len(ev.Body) > 1200 || strings.Count(ev.Body, "\n") > 24
	}
	role := strings.ToLower(strings.TrimSpace(e.AuthorRole))
	if role == "" {
		switch {
		case e.Kind == platform.EventCommentYou:
			role = platform.EventRoleYou
		case e.Kind == platform.EventCommentProgram || ev.HasBody:
			role = platform.EventRoleProgram
		}
	}
	ev.AuthorRole = role
	ev.RoleClass, ev.RoleLabel = eventRoleView(role)
	if ev.Author != "" {
		ev.Initial = authorInitial(ev.Author)
	}
	switch e.Kind {
	case platform.EventReopened:
		ev.Class, ev.LabelKey = "state", "Report reopened"
		if e.Origin == "program_request" {
			ev.LabelKey = "Additional information requested"
		}
	case platform.EventRejection:
		ev.Class, ev.LabelKey = "state", "Report rejected"
	case platform.EventAssignment:
		ev.Class, ev.LabelKey = "state", "Triage assignment"
	case platform.EventActivity:
		ev.Class, ev.LabelKey = "state", "Platform activity"
		if e.Origin == "listing_activity" {
			ev.LabelKey = "Listing timestamp changed"
		}
	case platform.EventState:
		ev.Class = "state"
		if e.To == "" {
			if e.PlatformLabel != "" {
				ev.Label = e.PlatformLabel
				break
			}
			ev.LabelKey = "State change · destination unavailable"
			break
		}
		if strings.EqualFold(e.To, "submitted") {
			ev.LabelKey = "Submitted"
			break
		}
		if e.From != "" {
			ev.Label = "State: " + e.From + " → " + e.To
			ev.LabelKey, ev.Arg1, ev.Arg2, ev.ArgCount = "State: %s → %s", e.From, e.To, 2
		} else {
			ev.Label = "State: " + e.To
			ev.LabelKey, ev.Arg1, ev.ArgCount = "State: %s", e.To, 1
		}
	case platform.EventSeverity:
		ev.Class = "severity"
		if e.From != "" {
			ev.Label = "Severity: " + e.From + " → " + orUnrated(e.To)
			ev.LabelKey, ev.Arg1, ev.Arg2, ev.ArgCount = "Severity: %s → %s", e.From, orUnrated(e.To), 2
		} else {
			ev.Label = "Severity: " + orUnrated(e.To)
			ev.LabelKey, ev.Arg1, ev.ArgCount = "Severity: %s", orUnrated(e.To), 1
		}
	case platform.EventBounty:
		ev.Class = "bounty"
		if e.To != "" && e.To != "bounty" {
			ev.Label = "Awarded: " + e.To
			ev.LabelKey, ev.Arg1, ev.ArgCount = "Awarded: %s", e.To, 1
		} else {
			ev.Label = "Bounty awarded"
			ev.LabelKey = "Bounty awarded"
		}
	case platform.EventCommentProgram:
		ev.Label, ev.LabelKey, ev.Class = "The program commented", "The program commented", "program"
	case platform.EventCommentYou:
		ev.Label, ev.LabelKey, ev.Class = "You commented", "You commented", "you"
	default:
		ev.Label = e.Kind
	}
	return ev
}

func eventRoleView(role string) (class, label string) {
	switch role {
	case platform.EventRoleYou:
		return platform.EventRoleYou, "You"
	case platform.EventRoleTriage:
		return platform.EventRoleTriage, "Triage"
	case platform.EventRoleStaff:
		return platform.EventRoleStaff, "Staff"
	case platform.EventRoleBot:
		return platform.EventRoleBot, "Bot"
	default:
		return platform.EventRoleProgram, "Program"
	}
}

func authorInitial(author string) string {
	s := strings.TrimLeft(author, "@")
	var first rune
	for _, r := range s {
		if first == 0 {
			first = r
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return string(unicode.ToUpper(r))
		}
	}
	if first != 0 {
		return string(unicode.ToUpper(first))
	}
	return ""
}

func orUnrated(s string) string {
	if s == "" {
		return "unrated"
	}
	return s
}

// reportAction runs a POST on one report and goes back to it.
func (s *server) reportAction(w http.ResponseWriter, r *http.Request, do func(id int64) (string, error)) {
	id, ok := reportID(r)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	to, err := do(id)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "No such report.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if to == "" {
		to = "/reports/" + strconv.FormatInt(id, 10)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// snoozeReport puts a report out of "needs you" and "gone quiet" for a
// week or a month (days=7, 30), or wakes it (days=0).
func (s *server) snoozeReport(w http.ResponseWriter, r *http.Request) {
	s.reportAction(w, r, func(id int64) (string, error) {
		days, _ := strconv.Atoi(r.PostFormValue("days"))
		var until *time.Time
		if days > 0 {
			t := s.Store.Now().Add(time.Duration(min(days, 365)) * 24 * time.Hour)
			until = &t
		}
		return "", s.Store.SnoozeReport(r.Context(), id, until)
	})
}

func (s *server) muteReport(w http.ResponseWriter, r *http.Request) {
	s.reportAction(w, r, func(id int64) (string, error) {
		return "", s.Store.MuteReport(r.Context(), id, r.PostFormValue("muted") == "1")
	})
}

func (s *server) resetReport(w http.ResponseWriter, r *http.Request) {
	s.reportAction(w, r, func(id int64) (string, error) {
		return "/reports/" + strconv.FormatInt(id, 10) + "?msg=report-reset", s.Store.ResetReportEdits(r.Context(), id)
	})
}

func (s *server) deleteReport(w http.ResponseWriter, r *http.Request) {
	s.reportAction(w, r, func(id int64) (string, error) {
		return "/reports?msg=report-deleted", s.Store.DeleteManualReport(r.Context(), id)
	})
}

// reportStateOptions and reportSeverityOptions fill the form's choices.
func reportStateOptions() []struct{ Key, Label string } { return reports.States }

func reportSeverityOptions() []struct{ Key, Label string } { return reports.Severities }
