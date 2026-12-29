package reports

import (
	"fmt"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/store"
)

// Evidence is built by inclusion. Text written by people is not safe to
// export by applying a handful of credential or email regexes. Reports,
// replies, attachments and local references stay on the private detail.
type Evidence struct {
	Redacted          bool   `json:"redacted"`
	PlatformState     string `json:"platform_state"`
	State             string `json:"state"`
	RejectionCategory string `json:"rejection_category"`
	RejectionReason   string `json:"rejection_reason"`
	ClaimedSeverity   string `json:"claimed_severity"`
	DecidedSeverity   string `json:"decided_severity"`
	ReportAttachments int    `json:"attachment_count"`
	platform.ReportDecisions
	RetestStatus   string             `json:"retest_status"`
	RetestOutcome  string             `json:"retest_outcome"`
	LastRetestedAt *time.Time         `json:"last_retested_at"`
	Rejections     []EvidenceDecision `json:"rejection_history"`
	Retests        []EvidenceRetest   `json:"retest_history"`
	Events         []EvidenceEvent    `json:"events"`
	Versions       []EvidenceVersion  `json:"body_versions"`
}

type EvidenceDecision struct {
	ObservedAt time.Time  `json:"observed_at"`
	DecisionAt *time.Time `json:"decision_at"`
	Category   string     `json:"rejection_category"`
	Reason     string     `json:"rejection_reason"`
}

type EvidenceRetest struct {
	At             *time.Time `json:"recorded_at"`
	LastRetestedAt *time.Time `json:"last_retested_at"`
	Status         string     `json:"retest_status"`
	Outcome        string     `json:"retest_outcome"`
	Hours          *float64   `json:"hours_spent"`
}

type EvidenceEvent struct {
	At          time.Time `json:"at"`
	Type        string    `json:"event_type"`
	Origin      string    `json:"origin,omitempty"`
	From        string    `json:"from,omitempty"`
	To          string    `json:"to,omitempty"`
	Attachments int       `json:"attachment_count"`
}

type EvidenceVersion struct {
	Version     int       `json:"version"`
	At          time.Time `json:"observed_at"`
	Changed     []string  `json:"changed_sections"`
	Description int       `json:"description_bytes"`
	PoC         int       `json:"poc_bytes"`
	Impact      int       `json:"impact_bytes"`
}

func evidenceState(s string) string {
	switch strings.ToLower(s) {
	case "":
		return ""
	case "submitted", "new", "draft", "triaged", "triaging", "pending", "pending-program-review", "needs-more-info", "needs_more_info", "info_requested", "in analysis", "in_analysis", "analysis", "in progress", "triage", "in triage", "under analysis", "analyzing", "analysing", "being analyzed", "being analysed", "in review", "in_review", "under review", "accepted", "validated", "fixed", "resolved", "retesting", "reopened", "closed", "duplicate", "accepted_risk", "rejected", "declined", "invalid", "informative", "not applicable", "not_applicable", "out of scope", "out_of_scope", "spam", "unresolved", "notapplicable", "outofscope", "not accepted", "not_accepted":
		return s
	default:
		return "redacted"
	}
}

func evidenceCategory(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "not verifiable", "not_verifiable", "not reproducible", "not_reproducible", "cannot reproduce", "test data", "test_data", "environment changed", "environment_changed", "out of scope", "duplicate", "informative", "invalid", "not applicable", "insufficient evidence", "no impact", "无法复现", "测试数据", "环境变更", "无法验证":
		return strings.TrimSpace(s)
	default:
		return "redacted"
	}
}

// Only fixed, non-identifying reason fragments leave HuntDeck. No fallback
// to verbatim platform text, even when a message looks harmless.
func evidenceReason(s string) string {
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	var matches []string
	for _, phrase := range []string{"404 not found", "not verifiable", "not reproducible", "unable to verify", "unable to reproduce", "cannot confirm", "cannot reproduce", "could not reproduce", "test data", "environment changed", "out of scope", "duplicate", "insufficient evidence", "no security impact", "无法复现", "测试数据", "环境变更", "无法验证"} {
		if strings.Contains(low, phrase) {
			matches = append(matches, phrase)
		}
	}
	if len(matches) == 0 {
		return "redacted"
	}
	return strings.Join(matches, " · ")
}

func RedactedEvidence(data store.ReportEvidenceData) Evidence {
	r := data.Report
	out := Evidence{Redacted: true, PlatformState: evidenceState(r.RawState), State: evidenceState(r.State),
		RejectionCategory: evidenceCategory(r.RejectionCategory), RejectionReason: evidenceReason(r.RejectionReason),
		ReportDecisions: r.ReportDecisions, RetestStatus: r.RetestStatus, RetestOutcome: r.RetestOutcome, LastRetestedAt: r.LastRetestedAt,
		ReportAttachments: len(r.Attachments), Events: []EvidenceEvent{}, Versions: []EvidenceVersion{}}
	out.Rejections = []EvidenceDecision{}
	for _, item := range data.Rejections {
		out.Rejections = append(out.Rejections, EvidenceDecision{ObservedAt: item.ObservedAt, DecisionAt: item.DecisionAt, Category: evidenceCategory(item.Category), Reason: evidenceReason(item.Reason)})
	}
	out.Retests = []EvidenceRetest{}
	for _, item := range data.Retests {
		out.Retests = append(out.Retests, EvidenceRetest{At: item.RecordedAt, LastRetestedAt: item.LastRetestedAt, Status: item.RetestStatus, Outcome: item.RetestOutcome, Hours: item.HoursSpent})
	}
	if SeverityRank(strings.ToLower(r.ClaimedSeverity)) != 0 {
		out.ClaimedSeverity = r.ClaimedSeverity
	}
	if SeverityRank(strings.ToLower(r.DecidedSeverity)) != 0 {
		out.DecidedSeverity = r.DecidedSeverity
	}
	for _, e := range r.Timeline(data.Events) {
		typ := platform.EventType(e.Kind, e.From, e.To)
		v := EvidenceEvent{At: e.At, Attachments: len(e.Attachments), Type: typ}
		switch typ {
		case platform.EventReopened, platform.EventRejection, "state_transition", "submitted":
			v.From, v.To = evidenceState(e.From), evidenceState(e.To)
		case "comment", platform.EventAssignment, platform.EventSeverity, platform.EventBounty:
		default:
			v.Type = platform.EventActivity
		}
		switch e.Origin {
		case "status_history", "activity", "platform_page", "comments", "rejected_at", "listing_activity", "program_request", "platform":
			v.Origin = e.Origin
		}
		out.Events = append(out.Events, v)
	}
	var previous store.ReportVersion
	for _, v := range data.Versions {
		rec := EvidenceVersion{Version: v.Version, At: v.ObservedAt, Changed: []string{}, Description: len(v.Body), PoC: len(v.PoC), Impact: len(v.Impact)}
		if v.Body != previous.Body {
			rec.Changed = append(rec.Changed, "description")
		}
		if v.PoC != previous.PoC {
			rec.Changed = append(rec.Changed, "poc")
		}
		if v.Impact != previous.Impact {
			rec.Changed = append(rec.Changed, "impact")
		}
		out.Versions = append(out.Versions, rec)
		previous = v
	}
	return out
}

func (e Evidence) Markdown() string {
	var b strings.Builder
	text := func(s string) string {
		if s == "" {
			return "—"
		}
		return s
	}
	date := func(at *time.Time) string {
		if at == nil {
			return "—"
		}
		return at.UTC().Format(time.RFC3339Nano)
	}
	fmt.Fprintf(&b, "# HuntDeck · Redacted report history\n\n| Field | Value |\n|---|---|\n")
	for _, pair := range [][2]string{
		{"Platform state", e.PlatformState}, {"Normalized state", e.State}, {"Rejection category", e.RejectionCategory}, {"Reason · redacted", e.RejectionReason},
		{"Claimed severity", e.ClaimedSeverity}, {"Decided severity", e.DecidedSeverity}, {"First rejection", date(e.FirstRejectedAt)},
		{"Reopened", date(e.ReopenedAt)}, {"Reopening source", e.ReopenedSource}, {"Reopening reason", e.ReopenedReason},
		{"Post-closure activity", date(e.PostClosureAt)}, {"Activity reason", e.PostClosureReason},
		{"Decision", date(e.LastDecisionAt)}, {"Decision source", e.DecisionSource}, {"Rejected again", date(e.RejectedAgainAt)},
		{"Retest", e.RetestStatus}, {"Outcome", e.RetestOutcome}, {"Last retested", date(e.LastRetestedAt)}, {"Attachments", fmt.Sprint(e.ReportAttachments)},
	} {
		fmt.Fprintf(&b, "| %s | %s |\n", pair[0], text(pair[1]))
	}
	if len(e.Rejections) > 0 {
		b.WriteString("\n## Rejection history\n\n| Observed (UTC) | Decision (UTC) | Category | Reason · redacted |\n|---|---|---|---|\n")
		for _, v := range e.Rejections {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", date(&v.ObservedAt), date(v.DecisionAt), text(v.Category), text(v.Reason))
		}
	}
	if len(e.Retests) > 0 {
		b.WriteString("\n## Review history\n\n| Recorded (UTC) | Last retested (UTC) | Status | Result | Hours |\n|---|---|---|---|---:|\n")
		for _, v := range e.Retests {
			hours := "—"
			if v.Hours != nil {
				hours = fmt.Sprint(*v.Hours)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", date(v.At), date(v.LastRetestedAt), text(v.Status), text(v.Outcome), hours)
		}
	}
	b.WriteString("\n## Events\n\n| UTC | Event | Source | From | To | Attachments |\n|---|---|---|---|---|---:|\n")
	for _, v := range e.Events {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d |\n", date(&v.At), v.Type, text(v.Origin), text(v.From), text(v.To), v.Attachments)
	}
	b.WriteString("\n## Write-up versions\n\n| Version | Observed (UTC) | Changed sections | Description bytes | PoC bytes | Impact bytes |\n|---:|---|---|---:|---:|---:|\n")
	for _, v := range e.Versions {
		fmt.Fprintf(&b, "| %d | %s | %s | %d | %d | %d |\n", v.Version, date(&v.At), strings.Join(v.Changed, ", "), v.Description, v.PoC, v.Impact)
	}
	return b.String()
}
