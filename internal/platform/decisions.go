package platform

import (
	"slices"
	"strings"
	"time"
)

// ReportDecisions is a projection of dated, public platform activity. Neither
// last sync nor the list's current state supplies a missing historical event.
type ReportDecisions struct {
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
	return rejectionState(s)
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
	var renewed bool
	for _, e := range events {
		if e.At.IsZero() {
			continue
		}
		at := e.At.UTC()
		typ := EventType(e.Kind, e.From, e.To)
		isState := e.Kind == EventState || e.Kind == EventRejection || e.Kind == EventReopened
		if isState && (typ == EventRejection || terminalState(e.To)) {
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
			renewed = false
			afterRejection = false
			continue
		}
		if typ == "submitted" || e.Kind == EventBounty || e.Origin == "listing_activity" && renewed {
			continue
		}
		// A dated transition from a terminal state is sufficient even if an
		// earlier decision is missing. Its date remains unknown in that case.
		explicit := typ == EventReopened || isState && openState(e.To) && terminal != nil
		if terminal != nil && !at.After(*terminal) {
			continue
		}
		if !explicit && (terminal == nil || renewed) {
			continue
		}
		if renewed && d.ReopenedSource == "platform" {
			continue
		}
		if terminal == nil && rejectionState(e.From) {
			afterRejection = true
		}
		if !explicit && typ != "comment" && typ != EventAssignment && typ != EventActivity && typ != EventSeverity {
			continue
		}
		d.ReopenedSource, d.ReopenedReason = "inferred", "activity_after_terminal"
		if explicit && e.Origin != "listing_activity" {
			d.ReopenedSource, d.ReopenedReason = "platform", "state_transition"
		}
		if !explicit && typ == EventAssignment {
			d.ReopenedReason = "assignment_after_terminal"
		}
		if !explicit && typ == "comment" {
			d.ReopenedReason = "comment_after_terminal"
		}
		d.ReopenedAt = &at
		// A new activity may start the next cycle. Keep the previous
		// completed cycle until a later dated rejection replaces it.
		if afterRejection && d.FirstRejectedAt != nil && d.FirstReopenedAt == nil && at.After(*d.FirstRejectedAt) {
			d.FirstReopenedAt = &at
		}
		renewed = true
	}
	return d
}
