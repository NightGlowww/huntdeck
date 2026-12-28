package gobugfree

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type commentActorJSON struct {
	Username     string `json:"username"`
	Handle       string `json:"handle"`
	DisplayName  string `json:"displayName"`
	Name         string `json:"name"`
	Role         string `json:"role"`
	Type         string `json:"type"`
	IsStaff      *bool  `json:"isStaff"`
	IsResearcher *bool  `json:"isResearcher"`
}

// flexibleActor decodes either a JSON string username or a commentActorJSON object.
type flexibleActor struct {
	Name         string
	Role         string
	IsStaff      *bool
	IsResearcher *bool
}

func (a *flexibleActor) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*a = flexibleActor{}
		return nil
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		*a = flexibleActor{Name: strings.TrimSpace(s)}
		return nil
	}
	var obj commentActorJSON
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	*a = flexibleActor{
		Name:         firstNonEmpty(obj.Username, obj.Handle, obj.DisplayName, obj.Name),
		Role:         firstNonEmpty(obj.Role, obj.Type),
		IsStaff:      obj.IsStaff,
		IsResearcher: obj.IsResearcher,
	}
	return nil
}

type reportBodyJSON struct {
	Description    string `json:"description"`
	Steps          string `json:"steps"`
	PoC            string `json:"poc"`
	Impact         string `json:"impact"`
	Recommendation string `json:"recommendation"`
}

type reportActivityJSON struct {
	ID            json.RawMessage `json:"id"`
	Kind          string          `json:"kind"`
	At            string          `json:"at"`
	CreatedAt     string          `json:"createdAt"`
	Author        flexibleActor   `json:"author"`
	AuthorParty   string          `json:"authorParty"`
	Body          string          `json:"body"`
	From          string          `json:"from"`
	To            string          `json:"to"`
	Visibility    string          `json:"visibility"`
	Internal      bool            `json:"internal"`
	IsInternal    bool            `json:"isInternal"`
	Private       bool            `json:"private"`
	IsPrivate     bool            `json:"isPrivate"`
	Attachments   json.RawMessage `json:"attachments"`
	Type          string          `json:"type"`
	Message       string          `json:"message"`
	statusLabel   string
	fromSSR       bool
	localWallTime bool
}

type reportStatusHistoryJSON struct {
	CreatedAt  string `json:"createdAt"`
	Status     string `json:"status"`
	Internal   bool   `json:"internal"`
	IsInternal bool   `json:"isInternal"`
	Private    bool   `json:"private"`
	IsPrivate  bool   `json:"isPrivate"`
	Visibility string `json:"visibility"`
	From       string `json:"from"`
	To         string `json:"to"`
	At         string `json:"at"`
}

type reportCommentJSON struct {
	ID          json.RawMessage `json:"id"`
	Body        string          `json:"body"`
	Comment     string          `json:"comment"`
	Message     string          `json:"message"`
	Content     string          `json:"content"`
	Text        string          `json:"text"`
	Internal    bool            `json:"internal"`
	IsInternal  bool            `json:"isInternal"`
	Private     bool            `json:"private"`
	IsPrivate   bool            `json:"isPrivate"`
	Visibility  string          `json:"visibility"`
	AuthorParty string          `json:"authorParty"`
	Role        string          `json:"role"`
	AuthorRole  string          `json:"authorRole"`
	UserRole    string          `json:"userRole"`
	Type        string          `json:"type"`
	CreatedAt   string          `json:"createdAt"`
	Created     string          `json:"created_at"`
	UpdatedAt   string          `json:"updatedAt"`
	Author      flexibleActor   `json:"author"`
	User        flexibleActor   `json:"user"`
	CreatedBy   flexibleActor   `json:"createdBy"`
	Attachments json.RawMessage `json:"attachments"`
}

type reportAssessmentJSON struct {
	Severity      string   `json:"severity"`
	CVSSScore     *float64 `json:"cvssScore"`
	CVSSVector    string   `json:"cvssVector"`
	Justification string   `json:"justification"`
}

type reportStructuredContentJSON struct {
	AssetIdentifier string                `json:"assetIdentifier"`
	CWE             string                `json:"cwe"`
	ScopeEntryID    string                `json:"scopeEntryId"`
	Feedback        string                `json:"feedback"`
	Submitted       *reportAssessmentJSON `json:"submitted"`
	Decided         *reportAssessmentJSON `json:"decided"`
}

type reportDetailJSON struct {
	fromPage          bool
	Attachments       json.RawMessage              `json:"attachments"`
	RejectedAt        string                       `json:"rejectedAt"`
	Feedback          string                       `json:"feedback"`
	Content           string                       `json:"content"`
	Body              *reportBodyJSON              `json:"body"`
	Activity          []reportActivityJSON         `json:"activity"`
	StatusHistory     []reportStatusHistoryJSON    `json:"statusHistory"`
	Comments          []reportCommentJSON          `json:"comments"`
	AssetIdentifier   string                       `json:"assetIdentifier"`
	CWE               string                       `json:"cwe"`
	CVSSScore         *float64                     `json:"cvssScore"`
	CVSSVector        string                       `json:"cvssVector"`
	FirstRespondedAt  string                       `json:"firstRespondedAt"`
	InfoRequestedAt   string                       `json:"infoRequestedAt"`
	ResolvedAt        string                       `json:"resolvedAt"`
	Points            *int                         `json:"points"`
	RejectionCategory string                       `json:"rejectionCategory"`
	RejectionReason   string                       `json:"rejectionReason"`
	TriageMode        string                       `json:"triageMode"`
	StructuredContent *reportStructuredContentJSON `json:"structuredContent"`
}

func (c *Client) fetchReportDetail(ctx context.Context, reportID string, rejected bool) (reportDetailJSON, bool, error) {
	path := fmt.Sprintf("/reports/%s", url.PathEscape(reportID))
	var detail reportDetailJSON
	err := c.getJSON(ctx, path, &detail)
	if err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return reportDetailJSON{}, false, err
		}
		if errors.Is(err, errNotFound) {
			return reportDetailJSON{}, false, nil
		}
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == 403 || ae.Status == 404 || ae.Status == 405) {
			return reportDetailJSON{}, false, nil
		}
		// Non-auth decode/HTML or unexpected non-403/404/405 error: fall back to SSR HTML.
		body, herr := c.getHTMLNoRefuse(ctx, path)
		if herr == nil && len(body) > 0 {
			if parsed, ok := parseReportDetailHTML(body); ok && validReportDetail(parsed) {
				return parsed, true, nil
			}
		}
		c.log.Debug("gobugfree: report detail fetch unavailable", "report", reportID, "err", err)
		return reportDetailJSON{}, false, nil
	}

	if !detail.fromPage && (!hasReportDetailContent(detail) || rejected && (detail.RejectionCategory == "" || detail.RejectionReason == "")) {
		if body, herr := c.getHTMLNoRefuse(ctx, path); herr == nil && len(body) > 0 {
			if parsed, ok := parseReportDetailHTML(body); ok {
				mergeReportDetail(&detail, parsed)
			}
		}
	}
	return detail, validReportDetail(detail), nil
}

func validReportDetail(detail reportDetailJSON) bool {
	return hasReportDetailContent(detail) || detail.RejectionReason != "" || detail.RejectionCategory != "" || detail.StructuredContent != nil || detail.Feedback != "" || detail.RejectedAt != "" || len(detail.Attachments) > 0 || detail.TriageMode != "" || detail.Points != nil || detail.ResolvedAt != ""
}

func hasReportDetailContent(d reportDetailJSON) bool {
	if strings.TrimSpace(d.Content) != "" || len(d.Activity) > 0 || len(d.StatusHistory) > 0 || len(d.Comments) > 0 {
		return true
	}
	if d.Body != nil && (strings.TrimSpace(d.Body.Description) != "" ||
		strings.TrimSpace(d.Body.Steps) != "" ||
		strings.TrimSpace(d.Body.PoC) != "" ||
		strings.TrimSpace(d.Body.Impact) != "" ||
		strings.TrimSpace(d.Body.Recommendation) != "") {
		return true
	}
	return false
}

func mergeReportDetail(dst *reportDetailJSON, src reportDetailJSON) {
	dst.RejectionCategory = firstNonEmpty(dst.RejectionCategory, src.RejectionCategory)
	dst.RejectionReason = firstNonEmpty(dst.RejectionReason, src.RejectionReason)
	dst.TriageMode = firstNonEmpty(dst.TriageMode, src.TriageMode)
	dst.Feedback = firstNonEmpty(dst.Feedback, src.Feedback)
	if dst.Points == nil {
		dst.Points = src.Points
	}
	if dst.StructuredContent == nil {
		dst.StructuredContent = src.StructuredContent
	} else if src.StructuredContent != nil {
		if dst.StructuredContent.Submitted == nil {
			dst.StructuredContent.Submitted = src.StructuredContent.Submitted
		}
		if dst.StructuredContent.Decided == nil {
			dst.StructuredContent.Decided = src.StructuredContent.Decided
		}
	}
	if dst.CVSSScore == nil {
		dst.CVSSScore = src.CVSSScore
	}
	dst.Content = firstNonEmpty(dst.Content, src.Content)
	if src.Body != nil {
		if dst.Body == nil {
			cp := *src.Body
			dst.Body = &cp
		} else {
			dst.Body.Description = firstNonEmpty(dst.Body.Description, src.Body.Description)
			dst.Body.Steps = firstNonEmpty(dst.Body.Steps, src.Body.Steps)
			dst.Body.PoC = firstNonEmpty(dst.Body.PoC, src.Body.PoC)
			dst.Body.Impact = firstNonEmpty(dst.Body.Impact, src.Body.Impact)
			dst.Body.Recommendation = firstNonEmpty(dst.Body.Recommendation, src.Body.Recommendation)
		}
	}
	if len(dst.Activity) == 0 && len(src.Activity) > 0 {
		dst.Activity = src.Activity
	}
	if len(dst.StatusHistory) == 0 && len(src.StatusHistory) > 0 {
		dst.StatusHistory = src.StatusHistory
	}
	if len(dst.Comments) == 0 && len(src.Comments) > 0 {
		dst.Comments = src.Comments
	}
}

func (c *Client) applyReportDetail(r *platform.Report, item reportItemJSON, detail reportDetailJSON, opt platform.ReportSyncOptions) {
	r.Detailed = true
	alignReportTimes(&detail, r.SubmittedAt)
	if rejected := parseTime(detail.RejectedAt); rejected != nil && r.RawState == "rejected" {
		r.ClosedAt = rejected
	}
	if sc := detail.StructuredContent; sc != nil {
		if sc.Submitted != nil && r.SubmittedSeverity == "" {
			if sub := mapReportSeverity(sc.Submitted.Severity); sub != "" {
				r.SubmittedSeverity = sub
			}
		}
		var decided string
		if sc.Decided != nil {
			decided = mapReportSeverity(sc.Decided.Severity)
			if decided != "" {
				r.Severity = decided
			}
			if sc.Decided.CVSSScore != nil && *sc.Decided.CVSSScore >= 0 {
				v := *sc.Decided.CVSSScore
				r.CVSS = &v
			}
		}
		if r.Severity == "" && r.SubmittedSeverity != "" && isOpenOrValidReportState(r.State) {
			r.Severity = r.SubmittedSeverity
		}
		if r.SubmittedSeverity != "" && decided != "" {
			r.SeverityChanged = r.SubmittedSeverity != decided
		}
	}
	if r.CVSS == nil && detail.CVSSScore != nil && *detail.CVSSScore >= 0 {
		v := *detail.CVSSScore
		r.CVSS = &v
	}

	if strings.TrimSpace(detail.InfoRequestedAt) != "" && !isTerminalReportState(r.State) {
		r.WaitingOn = "you"
	}
	if resAt := parseTime(detail.ResolvedAt); resAt != nil {
		r.ClosedAt = resAt
	}

	stateEvents, hadSubmitted := buildStateEvents(r, detail, opt.IncludeComments)
	commentEvents := c.buildCommentEvents(detail, opt.IncludeComments)

	r.Comments = 0

	var earliestProgramComment *time.Time
	for i := range commentEvents {
		if commentEvents[i].Kind == platform.EventAssignment {
			continue
		}
		r.Comments++
		at := commentEvents[i].At
		if commentEvents[i].Kind == platform.EventCommentYou {
			if r.LastHunterActivityAt == nil || at.After(*r.LastHunterActivityAt) {
				t := at
				r.LastHunterActivityAt = &t
			}
		} else {
			if earliestProgramComment == nil || at.Before(*earliestProgramComment) {
				t := at
				earliestProgramComment = &t
			}
			if r.LastProgramActivityAt == nil || at.After(*r.LastProgramActivityAt) {
				t := at
				r.LastProgramActivityAt = &t
			}
		}
	}

	if fr := parseTime(detail.FirstRespondedAt); fr != nil {
		r.FirstResponseAt = fr
	} else if earliestProgramComment != nil {
		r.FirstResponseAt = earliestProgramComment
	}

	allEvents := make([]platform.ReportEvent, 0, len(stateEvents)+len(commentEvents))
	allEvents = append(allEvents, stateEvents...)
	allEvents = append(allEvents, commentEvents...)
	if len(allEvents) == 0 && !r.SubmittedAt.IsZero() && hadSubmitted {
		allEvents = append(allEvents, platform.ReportEvent{
			At:         r.SubmittedAt,
			Kind:       platform.EventState,
			To:         "submitted",
			ExternalID: "submitted:0",
		})
	}
	slices.SortStableFunc(allEvents, func(a, b platform.ReportEvent) int {
		return a.At.Compare(b.At)
	})
	for i := range allEvents {
		at := allEvents[i].At
		if r.LastActivityAt == nil || at.After(*r.LastActivityAt) {
			t := at
			r.LastActivityAt = &t
		}
	}
	r.Events = allEvents
	if r.ClosedAt == nil && isTerminalReportState(r.State) {
		r.ClosedAt = platform.DecisionHistory(allEvents).LastDecisionAt
	}

	if opt.IncludeBody && (detail.Body != nil || strings.TrimSpace(detail.Content) != "") {
		bodyText, pocText, impactText := assembleReportWriteup(detail)
		r.Body = platform.TrimReportBody(bodyText)
		r.PoC = platform.TrimReportBody(pocText)
		r.Impact = platform.TrimReportBody(impactText)
		r.BodySynced = r.Body != "" || r.PoC != "" || r.Impact != ""
	} else {
		r.Body = ""
		r.PoC = ""
		r.Impact = ""
		r.BodySynced = false
	}

	r.Raw = marshalReportRaw(item, &detail)
}

func classifyDetailRole(actor flexibleActor, roleStr, author, account string) (kind, role string) {
	if (actor.IsResearcher != nil && *actor.IsResearcher) ||
		roleStr == "researcher" || roleStr == "hunter" || roleStr == "reporter" ||
		roleStr == "author" || roleStr == "submitter" || roleStr == "you" ||
		(author != "" && account != "" && strings.EqualFold(author, account)) {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "triage") {
		return platform.EventCommentProgram, platform.EventRoleTriage
	}
	if (actor.IsStaff != nil && *actor.IsStaff) ||
		strings.Contains(roleStr, "staff") || strings.Contains(roleStr, "admin") ||
		strings.Contains(roleStr, "moderator") || strings.Contains(roleStr, "gobugfree") {
		return platform.EventCommentProgram, platform.EventRoleStaff
	}
	if strings.Contains(roleStr, "bot") || strings.Contains(roleStr, "system") {
		return platform.EventCommentProgram, platform.EventRoleBot
	}
	return platform.EventCommentProgram, platform.EventRoleProgram
}

func assembleReportWriteup(detail reportDetailJSON) (bodyText, pocText, impactText string) {
	if detail.Body != nil {
		var parts []string
		if d := strings.TrimSpace(detail.Body.Description); d != "" {
			parts = append(parts, d)
		}
		if s := strings.TrimSpace(detail.Body.Steps); s != "" {
			parts = append(parts, "## Reproduction Steps\n\n"+s)
		}
		if rec := strings.TrimSpace(detail.Body.Recommendation); rec != "" {
			parts = append(parts, "## Recommendation\n\n"+rec)
		}
		bodyText = strings.Join(parts, "\n\n")
		pocText = strings.TrimSpace(detail.Body.PoC)
		impactText = strings.TrimSpace(detail.Body.Impact)
	}
	if bodyText == "" && pocText == "" && impactText == "" {
		bodyText = strings.TrimSpace(detail.Content)
	}
	return bodyText, pocText, impactText
}
