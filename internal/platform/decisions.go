package platform

import (
	"slices"
	"strings"
	"time"
)

// ReportDecisions is a projection of dated, public platform activity. Neither
// last sync nor the list's current state supplies a missing historical event.
type ReportDecisions struct {
	PostClosureAt        *time.Time `json:"post_closure_at"`
	PostClosureReason    string     `json:"post_closure_reason"`
	FirstRejectedAt      *time.Time `json:"first_rejected_at"`
	FirstReopenedAt      *time.Time `json:"first_reopened_at"`
	FirstRejectedAgainAt *time.Time `json:"first_rejected_again_at"`
	ReopenedAt           *time.Time `json:"reopened_at"`
	ReopenedReason       string     `json:"reopened_reason"`
	ReopenedSource       string     `json:"reopened_source"`
	LastDecisionAt       *time.Time `json:"last_decision_at"`
	DecisionSource       string     `json:"decision_source"`
	RejectedAgainAt      *time.Time `json:"rejected_again_at"`
}

func stateKey(s string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(strings.ToLower(s)), "_"), "-", "_")
}

func rejectionState(s string) bool {
	switch stateKey(s) {
	case "rejected", "declined", "not_applicable", "notapplicable", "not_accepted", "invalid":
		return true
	}
	return false
}

func terminalState(s string) bool {
	switch stateKey(s) {
	case "closed", "resolved", "fixed", "out_of_scope", "duplicate", "informative", "spam", "accepted_risk", "wont_fix", "not_applicable", "outofscope":
		return true
	}
	return rejectionState(s) || ExcludedFromReview(s)
}

func openState(s string) bool {
	switch stateKey(s) {
	case "new", "triaged", "triaging", "analysis", "in_progress", "triage", "in_triage", "analyzing", "analysing", "being_analyzed", "being_analysed", "reopened", "re_opened", "in_review", "in_analysis", "under_review", "under_analysis", "pending", "needs_more_info", "info_requested", "pending_program_review", "retesting":
		return true
	}
	return false
}

// EventType is independent of the legacy kind used to attribute comments
// and deliver notifications.
func EventType(kind, from, to string) string {
	switch kind {
	case EventState:
		switch {
		case rejectionState(to):
			return EventRejection
		case stateKey(to) == "reopened" || stateKey(to) == "re_opened" || terminalState(from) && openState(to):
			return EventReopened
		case stateKey(to) == "submitted":
			return "submitted"
		default:
			return "state_transition"
		}
	case EventCommentProgram, EventCommentYou:
		return "comment"
	}
	return kind
}

func DecisionHistory(events []ReportEvent) ReportDecisions {
	events = slices.Clone(events)
	slices.SortStableFunc(events, func(a, b ReportEvent) int { return a.At.Compare(b.At) })
	var d ReportDecisions
	var terminal *time.Time
	var afterRejection bool
	var renewed, excluded bool
	for _, e := range events {
		if e.At.IsZero() {
			continue
		}
		at := e.At.UTC()
		typ := EventType(e.Kind, e.From, e.To)
		isState := e.Kind == EventState || e.Kind == EventRejection || e.Kind == EventReopened
		if isState && (typ == EventRejection || terminalState(e.To)) {
			excluded = ExcludedFromReview(e.To)
			d.PostClosureAt, d.PostClosureReason = nil, ""
			if typ == EventRejection {
				if d.FirstRejectedAt == nil && !afterRejection {
					d.FirstRejectedAt = &at
				}
				if renewed && afterRejection && d.ReopenedAt != nil && at.After(*d.ReopenedAt) {
					d.RejectedAgainAt = &at
					if d.FirstRejectedAgainAt == nil && d.FirstReopenedAt != nil {
						d.FirstRejectedAgainAt = &at
					}
				}
			}
			afterRejection = typ == EventRejection
			renewed = false
			terminal = &at
			d.LastDecisionAt = &at
			d.DecisionSource = e.Origin
			if d.DecisionSource == "" {
				d.DecisionSource = "platform_event"
			}
			continue
		}
		if isState && (stateKey(e.To) == "accepted" || stateKey(e.To) == "validated") {
			d.LastDecisionAt = &at
			d.DecisionSource = e.Origin
			if d.DecisionSource == "" {
				d.DecisionSource = "platform_event"
			}
			terminal = nil
			d.PostClosureAt, d.PostClosureReason = nil, ""
			renewed = false
			afterRejection = false
			continue
		}
		if typ == "submitted" || e.Kind == EventBounty || terminal != nil && !at.After(*terminal) {
			continue
		}
		// Older snapshots stored a synthetic reopening for a moved list clock.
		// That timestamp alone says nothing about a platform decision.
		listing := e.Origin == "listing_activity"
		explicit := !listing && (typ == EventReopened || isState && openState(e.To) && terminal != nil)
		request := terminal != nil && !excluded && requestsSupplement(e)
		if !explicit && !request {
			if renewed || (terminal == nil && !listing) {
				continue
			}
			switch {
			case listing:
				d.PostClosureReason = "listing_after_terminal"
			case typ == "comment":
				d.PostClosureReason = "comment_after_terminal"
			case typ == EventAssignment:
				d.PostClosureReason = "assignment_after_terminal"
			case typ == EventActivity || typ == EventSeverity:
				d.PostClosureReason = "activity_after_terminal"
			default:
				continue
			}
			d.PostClosureAt = &at
			continue
		}
		if renewed {
			if explicit && d.ReopenedSource == "program_request" {
				d.ReopenedSource, d.ReopenedReason = "platform", "state_transition"
				d.ReopenedAt = &at
				if d.FirstRejectedAgainAt == nil && d.FirstReopenedAt != nil {
					d.FirstReopenedAt = &at
				}
			}
			continue
		}
		if terminal == nil && rejectionState(e.From) {
			afterRejection = true
		}
		d.PostClosureAt, d.PostClosureReason = nil, ""
		d.ReopenedSource, d.ReopenedReason = "platform", "state_transition"
		if !explicit {
			d.ReopenedSource, d.ReopenedReason = "program_request", "additional_information_requested"
		}
		d.ReopenedAt = &at
		if afterRejection && d.FirstRejectedAt != nil && d.FirstReopenedAt == nil && at.After(*d.FirstRejectedAt) {
			d.FirstReopenedAt = &at
		}
		renewed = true
	}
	return d
}
