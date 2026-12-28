package gobugfree

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

func eventID(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}

func buildStateEvents(r *platform.Report, detail reportDetailJSON, includeBodies bool) (events []platform.ReportEvent, hadSubmitted bool) {
	// Both feeds can be partial. Prefer a status history entry to its activity
	// mirror without dropping unrelated assignments or other public activity.
	add := func(e platform.ReportEvent) {
		if e.Kind == platform.EventState && isTriagedStatus(e.To) && (r.TriagedAt == nil || e.At.Before(*r.TriagedAt)) {
			at := e.At
			r.TriagedAt = &at
		}
		for i, old := range events {
			if !old.At.Equal(e.At) {
				continue
			}
			if old.Kind == e.Kind && strings.EqualFold(old.To, e.To) && (e.Kind == platform.EventState || e.Kind == platform.EventRejection || e.ExternalID == old.ExternalID) {
				if old.From == "" {
					events[i].From = e.From
				}
				if old.Body == "" {
					events[i].Body = e.Body
				}
				if len(old.Attachments) == 0 {
					events[i].Attachments = e.Attachments
				}
				return
			}
		}
		events = append(events, e)
	}
	for i, sh := range detail.StatusHistory {
		if isInternalReportNote(sh.Internal, sh.IsInternal, sh.Private || sh.IsPrivate, sh.Visibility, "") {
			continue
		}
		at := parseTime(firstNonEmpty(sh.At, sh.CreatedAt))
		if at == nil {
			continue
		}
		to := firstNonEmpty(sh.To, sh.Status)
		add(platform.ReportEvent{At: *at, Kind: platform.EventState, From: strings.TrimSpace(sh.From), To: to, Origin: "status_history", ExternalID: fmt.Sprintf("status:%d:%s", i, at.Format(time.RFC3339Nano))})
	}
	for i, a := range detail.Activity {
		if isInternalReportNote(a.Internal, a.IsInternal, a.Private || a.IsPrivate, a.Visibility, a.AuthorParty, a.Author.Role, a.Type, a.Kind) {
			continue
		}
		k := strings.ToLower(firstNonEmpty(a.Kind, a.Type))
		kind := platform.EventActivity
		to := strings.TrimSpace(a.To)
		switch k {
		case "comment", "message", "reply":
			continue
		case "submitted":
			hadSubmitted = true
			kind = platform.EventState
			to = "submitted"
		case "transition", "status", "status_change", "state_transition":
			kind = platform.EventState
		case "rejected", "rejection":
			kind = platform.EventRejection
			to = "rejected"
		case "reopened", "reopen":
			kind = platform.EventReopened
			to = "reopened"
		case "assigned", "assignment", "triage_assignment", "assignee_changed":
			kind = platform.EventAssignment
		case "internal", "internal_note", "private_note", "note", "draft", "":
			continue
		default:
			to = k
		}
		at := parseTime(firstNonEmpty(a.At, a.CreatedAt))
		if k == "submitted" && !r.SubmittedAt.IsZero() {
			at = &r.SubmittedAt
		}
		if at == nil {
			continue
		}
		extID := eventID(a.ID)
		if extID == "" {
			extID = fmt.Sprintf("activity:%d:%s", i, at.Format(time.RFC3339Nano))
			if k == "submitted" {
				extID = "submitted:0"
			}
		}
		e := platform.ReportEvent{At: *at, Kind: kind, From: strings.TrimSpace(a.From), To: to, ExternalID: extID, Origin: activityOrigin(a), Attachments: attachmentMetadata(a.Attachments)}
		if includeBodies && (kind != platform.EventActivity || k == "system" || k == "system_activity") {
			e.Body = platform.TrimEventBody(firstNonEmpty(a.Body, a.Message))
		}
		add(e)
	}
	if at := parseTime(detail.RejectedAt); at != nil && !slices.ContainsFunc(events, func(e platform.ReportEvent) bool {
		return e.At.Truncate(time.Minute).Equal(at.Truncate(time.Minute)) && strings.EqualFold(e.To, "rejected")
	}) {
		add(platform.ReportEvent{At: *at, Kind: platform.EventRejection, To: "rejected", Origin: "rejected_at", ExternalID: "rejected:" + at.Format(time.RFC3339Nano)})
	}
	return events, hadSubmitted
}

func activityOrigin(a reportActivityJSON) string {
	if a.fromSSR {
		return "platform_page"
	}
	return "activity"
}

func isTriagedStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "triaging", "triaged", "validated", "accepted", "in analysis", "in_analysis":
		return true
	}
	return false
}

// Never treat private notes as public just because an API moves the visibility
// indicator to a different field.
func isInternalReportNote(internal, isInternal, private bool, labels ...string) bool {
	if internal || isInternal || private {
		return true
	}
	for _, v := range labels {
		v = strings.ToLower(strings.TrimSpace(v))
		if strings.Contains(v, "internal") || strings.Contains(v, "private") || v == "draft" || v == "note" || v == "staff_only" || v == "researcher_only" {
			return true
		}
	}
	return false
}

func (c *Client) buildCommentEvents(detail reportDetailJSON, includeBodies bool) []platform.ReportEvent {
	var events []platform.ReportEvent
	account := c.Account()

	if len(detail.Comments) > 0 {
		for _, cm := range detail.Comments {
			if isInternalReportNote(cm.Internal, cm.IsInternal, cm.Private || cm.IsPrivate, cm.Visibility, cm.AuthorParty, cm.Type, cm.Role, cm.AuthorRole, cm.UserRole, cm.Author.Role, cm.User.Role, cm.CreatedBy.Role) {
				continue
			}
			at := parseTime(firstNonEmpty(cm.CreatedAt, cm.Created, cm.UpdatedAt))
			if at == nil {
				continue
			}
			actor := cm.Author
			if actor.Name == "" && actor.Role == "" && actor.IsStaff == nil && actor.IsResearcher == nil {
				switch {
				case cm.User.Name != "" || cm.User.Role != "" || cm.User.IsStaff != nil || cm.User.IsResearcher != nil:
					actor = cm.User
				case cm.CreatedBy.Name != "" || cm.CreatedBy.Role != "" || cm.CreatedBy.IsStaff != nil || cm.CreatedBy.IsResearcher != nil:
					actor = cm.CreatedBy
				}
			}
			author := actor.Name
			roleStr := strings.ToLower(firstNonEmpty(cm.AuthorParty, cm.AuthorRole, cm.UserRole, cm.Role, actor.Role, cm.Type))
			kind, role := classifyDetailRole(actor, roleStr, author, account)
			body := ""
			if includeBodies {
				body = platform.TrimEventBody(firstNonEmpty(cm.Body, cm.Comment, cm.Message, cm.Content, cm.Text))
			}
			extID := eventID(cm.ID)
			if isAssignment(cm.Type, role, firstNonEmpty(cm.Body, cm.Comment, cm.Message, cm.Content, cm.Text)) {
				kind = platform.EventAssignment
			}
			events = append(events, platform.ReportEvent{
				At:         *at,
				Kind:       kind,
				Author:     author,
				AuthorRole: role,
				Body:       body,
				ExternalID: extID, Origin: "comments", Attachments: attachmentMetadata(cm.Attachments),
			})
		}
	}

	for i, act := range detail.Activity {
		k := strings.ToLower(firstNonEmpty(act.Kind, act.Type))
		if k != "comment" && k != "message" && k != "reply" {
			continue
		}
		if isInternalReportNote(act.Internal, act.IsInternal, act.Private || act.IsPrivate, act.Visibility, act.AuthorParty, act.Author.Role, act.Type) {
			continue
		}
		at := parseTime(firstNonEmpty(act.At, act.CreatedAt))

		if at == nil {
			continue
		}
		author := act.Author.Name
		roleStr := strings.ToLower(firstNonEmpty(act.AuthorParty, act.Author.Role))
		kind, role := classifyDetailRole(act.Author, roleStr, author, account)
		body := ""
		if includeBodies {
			body = platform.TrimEventBody(firstNonEmpty(act.Body, act.Message))
		}
		extID := eventID(act.ID)
		if isAssignment(act.Type, role, firstNonEmpty(act.Body, act.Message)) {
			kind = platform.EventAssignment
		}
		if slices.ContainsFunc(events, func(e platform.ReportEvent) bool {
			return (extID != "" && e.ExternalID == extID) || (e.At.Equal(*at) && e.Kind == kind && e.Body == body && e.Author == author && (e.ExternalID == "" || extID == ""))
		}) {
			continue
		}
		if extID == "" || extID == "null" {
			extID = fmt.Sprintf("activity-comment:%d", i)
		}
		events = append(events, platform.ReportEvent{
			At:         *at,
			Kind:       kind,
			Author:     author,
			AuthorRole: role,
			Body:       body,
			ExternalID: extID, Origin: activityOrigin(act), Attachments: attachmentMetadata(act.Attachments),
		})
	}
	return events
}

func isAssignment(kind, role, body string) bool {
	switch strings.ToLower(kind) {
	case "assignment", "assigned", "triage_assignment":
		return true
	}
	l := strings.ToLower(body)
	// The report page can omit the team role on an automatic assignment.
	// Keep the message, but do not count it as a decision or human reply.
	if role == platform.EventRoleProgram && strings.Contains(l, "assigned to") && strings.Contains(l, "triage team") {
		return true
	}
	if role != platform.EventRoleBot && role != platform.EventRoleTriage && role != platform.EventRoleStaff {
		return false
	}
	return strings.Contains(l, "report has been assigned") || strings.Contains(l, "report was assigned") || strings.Contains(l, "assigned to a triager")
}
