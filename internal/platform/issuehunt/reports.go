package issuehunt

import (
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

const (
	reportsPageSize    = 200
	activitiesPageSize = 100
	messagesPageSize   = 100
	maxMessagePages    = 5
)

type pagedReports struct {
	Data    []reportJSON `json:"data"`
	Page    int          `json:"page"`
	PerPage int          `json:"perPage"`
	Total   int          `json:"total"`
}

type reportJSON struct {
	ID       string `json:"id"`
	Seen     bool   `json:"seen"`
	Metadata struct {
		Title  string `json:"title"`
		Number int64  `json:"number"`
		State  string `json:"state"`
		SentAt string `json:"sentAt"`
		Scope  *struct {
			Type        []string `json:"type"`
			Identifier  string   `json:"identifier"`
			VRTID       string   `json:"vrtId"`
			Criticality string   `json:"criticality"`
		} `json:"scope"`
	} `json:"metadata"`
	Program *struct {
		ID           string  `json:"id"`
		Slug         string  `json:"slug"`
		Name         string  `json:"name"`
		Type         string  `json:"type"`
		Activated    bool    `json:"activated"`
		CVSSVersion  string  `json:"cvssVersion"`
		CreditSystem *string `json:"creditSystem"`
		Organization *struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"organization"`
	} `json:"program"`
	Messages *struct {
		Count int `json:"count"`
	} `json:"messages"`
	Assessment    *assessmentJSON `json:"assessment"`
	OrgAssessment *assessmentJSON `json:"orgAssessment"`
	CreatedAt     string          `json:"createdAt"`
}

type assessmentJSON struct {
	Type     string   `json:"type"`
	Severity string   `json:"severity"`
	Score    *float64 `json:"score"`
}

type pagedActivities struct {
	Data    []activityJSON `json:"data"`
	Page    int            `json:"page"`
	PerPage int            `json:"perPage"`
	Total   int            `json:"total"`
}

type activityJSON struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	CreatedAt string          `json:"createdAt"`
	Date      string          `json:"date"`
	Report    json.RawMessage `json:"report"`
	ReportID  string          `json:"reportId"`
	Info      *struct {
		Amount   float64 `json:"amount"`
		System   string  `json:"system"`
		Currency string  `json:"currency"`
		Report   string  `json:"report"`
		ReportID string  `json:"reportId"`
	} `json:"info"`
}

// ReportsConfigured implements platform.ReportFetcher.
func (c *Client) ReportsConfigured() bool {
	return c.authenticated()
}

// FetchReports implements platform.ReportFetcher.
// It fetches GET /reports?perPage=200&page=1..N and GET /users/{userID}/activities
// to populate Paid bounties from "report.rewarded" events (info.system != "point"),
// fetches GET /reports/{id}/messages (best-effort) for reports whose marker
// changed up to maxDetails, and when ReportSyncOptions.IncludeBody is enabled,
// fetches write-ups from GET /reports/{id}. Internal notes are never kept.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, ErrAuth
	}
	userID, err := c.ensureAuth(ctx)
	if err != nil {
		return false, fmt.Errorf("issuehunt: reports auth: %w", err)
	}

	paymentsByReport, lastActByReport, activitiesOK, err := c.fetchRewardActivities(ctx, userID)
	if err != nil {
		return false, fmt.Errorf("issuehunt: reports activities: %w", err)
	}

	var batch []platform.Report
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := save(ctx, batch); err != nil {
			return err
		}
		batch = nil
		return nil
	}

	opt := platform.ReportSyncOptionsFrom(ctx)
	var listErr error
	details := 0
	var pages platform.ReportPages
	for pageNo := 1; ; pageNo++ {
		if pageNo > maxPages {
			_ = flush()
			return false, fmt.Errorf("issuehunt: reports exceeded %d pages", maxPages)
		}
		var page pagedReports
		path := fmt.Sprintf("/reports?perPage=%d&page=%d", reportsPageSize, pageNo)
		if err := c.getJSON(ctx, path, &page); err != nil {
			_ = flush()
			return false, fmt.Errorf("issuehunt: reports page %d: %w", pageNo, err)
		}

		perPage := page.PerPage
		if perPage <= 0 {
			perPage = reportsPageSize
		}
		more, err := platform.CheckReportPage(&pages, page.Data, func(r reportJSON) string { return r.ID }, platform.ReportPageInfo{Total: page.Total, PerPage: perPage})
		if err != nil || (page.Page > 0 && page.Page != pageNo) {
			return false, errors.Join(fmt.Errorf("issuehunt: incomplete reports page %d", pageNo), err, flush())
		}
		for _, item := range page.Data {
			payments := paymentsByReport[item.ID]
			actAt := lastActByReport[item.ID]
			itemPaymentsKnown := activitiesOK
			if !activitiesOK {
				if rp, ra, ok, rerr := c.fetchSingleReportActivities(ctx, item.ID); rerr != nil {
					_ = flush()
					return false, fmt.Errorf("issuehunt: report %s activities: %w", item.ID, rerr)
				} else if ok {
					payments = rp
					actAt = ra
					itemPaymentsKnown = true
				}
			}
			r := c.convertReport(item, payments, actAt, itemPaymentsKnown)
			if r.Key == "" || r.SubmittedAt.IsZero() {
				listErr = errors.New("issuehunt: invalid submitted report")
				continue
			}
			if known[r.Key] != r.Marker {
				needMsgs := item.Messages == nil || item.Messages.Count > 0
				if !needMsgs && !opt.IncludeBody {
					r.Detailed = true
				} else if details < maxDetails {
					details++
					msgsOK := !needMsgs
					if needMsgs {
						msgs, ok, merr := c.fetchReportMessages(ctx, item.ID)
						if merr != nil {
							_ = flush()
							return false, merr
						}
						if ok {
							applyReportMessages(&r, msgs, userID, opt.IncludeComments)
							msgsOK = true
						}
					}
					if opt.IncludeBody {
						body, poc, impact, wok, werr := c.fetchReportWriteup(ctx, item.ID)
						if werr != nil {
							_ = flush()
							return false, werr
						}
						if wok {
							r.Body = platform.TrimReportBody(body)
							r.PoC = platform.TrimReportBody(poc)
							r.Impact = platform.TrimReportBody(impact)
							r.BodySynced = true
						}
					}
					if msgsOK {
						r.Detailed = true
					}
				}
			}
			batch = append(batch, r)
			if len(batch) >= 50 {
				if err := flush(); err != nil {
					return false, err
				}
			}
		}

		if !more {
			break
		}
	}

	if err := flush(); err != nil {
		return false, err
	}
	return listErr == nil, listErr
}

func (c *Client) fetchRewardActivities(ctx context.Context, userID string) (
	payments map[string][]platform.ReportPayment,
	lastAt map[string]time.Time,
	ok bool,
	err error,
) {
	payments = map[string][]platform.ReportPayment{}
	lastAt = map[string]time.Time{}
	var pages platform.ReportPages
	for pageNo := 1; ; pageNo++ {
		if pageNo > maxPages {
			return payments, lastAt, false, fmt.Errorf("activities exceeded %d pages", maxPages)
		}
		var page pagedActivities
		path := fmt.Sprintf("/users/%s/activities?page=%d&perPage=%d", url.PathEscape(userID), pageNo, activitiesPageSize)
		if err := c.getJSON(ctx, path, &page); err != nil {
			// If user activities endpoint is unavailable on this deployment, return
			// PaymentsKnown=false without failing the whole report sync unless auth failed.
			if isHTTPStatus(err, 404) {
				return payments, lastAt, false, nil
			}
			return payments, lastAt, false, err
		}

		perPage := page.PerPage
		if perPage <= 0 {
			perPage = activitiesPageSize
		}
		more, err := platform.CheckReportPage(&pages, page.Data, nil, platform.ReportPageInfo{Total: page.Total, PerPage: perPage})
		if err != nil || (page.Page > 0 && page.Page != pageNo) {
			return payments, lastAt, false, errors.Join(fmt.Errorf("issuehunt: incomplete activities page %d", pageNo), err)
		}
		for idx, act := range page.Data {
			rid := extractActivityReportID(act)
			if rid == "" {
				continue
			}
			at := parseTime(firstNonEmpty(act.CreatedAt, act.Date))
			if at != nil {
				if cur, exists := lastAt[rid]; !exists || at.After(cur) {
					lastAt[rid] = *at
				}
			}
			if act.Type != "report.rewarded" || act.Info == nil {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(act.Info.System), "point") || act.Info.Amount <= 0 {
				continue
			}
			cur := currencyJPY
			if cstr := strings.ToUpper(strings.TrimSpace(act.Info.Currency)); cstr != "" {
				cur = cstr
			}
			ref := strings.TrimSpace(act.ID)
			if ref == "" {
				ref = fmt.Sprintf("%s-reward-%d-%d", rid, pageNo, idx)
			}
			var awardedAt time.Time
			if at != nil {
				awardedAt = *at
			}
			payments[rid] = append(payments[rid], platform.ReportPayment{
				Ref:       ref,
				Kind:      "bounty",
				Amount:    act.Info.Amount,
				Currency:  cur,
				AwardedAt: awardedAt,
			})
		}

		if !more {
			break
		}
	}

	return payments, lastAt, true, nil
}

func (c *Client) fetchSingleReportActivities(ctx context.Context, reportID string) (
	payments []platform.ReportPayment,
	lastAt time.Time,
	ok bool,
	err error,
) {
	path := fmt.Sprintf("/reports/%s/activities?page=1&perPage=%d", url.PathEscape(reportID), activitiesPageSize)
	var page pagedActivities
	if err := c.getJSON(ctx, path, &page); err != nil {
		if isHTTPStatus(err, 404, 403) {
			return nil, time.Time{}, false, nil
		}
		return nil, time.Time{}, false, err
	}
	for idx, act := range page.Data {
		at := parseTime(firstNonEmpty(act.CreatedAt, act.Date))
		if at != nil && at.After(lastAt) {
			lastAt = *at
		}
		if act.Type != "report.rewarded" || act.Info == nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(act.Info.System), "point") || act.Info.Amount <= 0 {
			continue
		}
		cur := currencyJPY
		if cstr := strings.ToUpper(strings.TrimSpace(act.Info.Currency)); cstr != "" {
			cur = cstr
		}
		ref := strings.TrimSpace(act.ID)
		if ref == "" {
			ref = fmt.Sprintf("%s-reward-%d", reportID, idx)
		}
		var awardedAt time.Time
		if at != nil {
			awardedAt = *at
		}
		payments = append(payments, platform.ReportPayment{
			Ref:       ref,
			Kind:      "bounty",
			Amount:    act.Info.Amount,
			Currency:  cur,
			AwardedAt: awardedAt,
		})
	}
	return payments, lastAt, true, nil
}

func extractActivityReportID(act activityJSON) string {
	if id := strings.TrimSpace(act.ReportID); id != "" {
		return id
	}
	if len(act.Report) > 0 {
		var s string
		if json.Unmarshal(act.Report, &s) == nil && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
		var obj struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(act.Report, &obj) == nil && strings.TrimSpace(obj.ID) != "" {
			return strings.TrimSpace(obj.ID)
		}
	}
	if act.Info != nil {
		return firstNonEmpty(act.Info.ReportID, act.Info.Report)
	}
	return ""
}

func (c *Client) convertReport(item reportJSON, payments []platform.ReportPayment, actAt time.Time, paymentsKnown bool) platform.Report {
	var progHandle, progName string
	var isPointProg bool
	if item.Program != nil {
		progHandle = firstNonEmpty(item.Program.Slug, item.Program.ID)
		progName = strings.TrimSpace(item.Program.Name)
		isPointProg = item.Program.CreditSystem != nil && strings.EqualFold(strings.TrimSpace(*item.Program.CreditSystem), "point")
	}

	rawState := strings.TrimSpace(item.Metadata.State)
	state := mapReportState(rawState)

	var submittedSev string
	if item.Metadata.Scope != nil {
		submittedSev = mapSeverity(item.Metadata.Scope.Criticality)
	}
	sev, cvss := effectiveAssessment(item, submittedSev)
	sevChanged := submittedSev != "" && sev != "" && submittedSev != sev

	submittedAt := parseTime(firstNonEmpty(item.Metadata.SentAt, item.CreatedAt))

	var comments int
	if item.Messages != nil {
		comments = item.Messages.Count
	}

	var filteredPayments []platform.ReportPayment
	var totalPaid float64
	var firstBountyAt *time.Time
	if !isPointProg {
		for _, p := range payments {
			if p.AwardedAt.IsZero() && submittedAt != nil {
				p.AwardedAt = *submittedAt
			}
			filteredPayments = append(filteredPayments, p)
			totalPaid += p.Amount
			if !p.AwardedAt.IsZero() && (firstBountyAt == nil || p.AwardedAt.Before(*firstBountyAt)) {
				t := p.AwardedAt
				firstBountyAt = &t
			}
		}
	}

	var lastActivity *time.Time
	if !actAt.IsZero() {
		t := actAt
		lastActivity = &t
	} else if submittedAt != nil {
		t := *submittedAt
		lastActivity = &t
	}

	var closedAt *time.Time
	if isTerminalReportState(state) && lastActivity != nil {
		t := *lastActivity
		closedAt = &t
	}

	r := platform.Report{
		Key:               item.ID,
		ProgramHandle:     progHandle,
		ProgramName:       progName,
		Title:             strings.TrimSpace(item.Metadata.Title),
		URL:               strings.TrimSuffix(c.web.String(), "/") + "/reports/" + url.PathEscape(item.ID),
		State:             state,
		RawState:          rawState,
		Severity:          sev,
		SubmittedSeverity: submittedSev,
		SeverityChanged:   sevChanged,
		CVSS:              cvss,
		FirstBountyAt:     firstBountyAt,
		ClosedAt:          closedAt,
		LastActivityAt:    lastActivity,
		Comments:          comments,
		Unread:            !item.Seen,
		Detailed:          false,
		PaymentsKnown:     paymentsKnown,
		Payments:          filteredPayments,
		Marker:            fmt.Sprintf("%s|%s|%d|%.2f|%d|%v", rawState, sev, comments, totalPaid, len(filteredPayments), item.Seen),
	}
	if submittedAt != nil {
		r.SubmittedAt = *submittedAt
	}

	// Allow-list metadata only (never write-up text).
	r.Raw, _ = json.Marshal(map[string]any{
		"id":             item.ID,
		"number":         item.Metadata.Number,
		"state":          rawState,
		"sentAt":         item.Metadata.SentAt,
		"program_slug":   progHandle,
		"messages_count": comments,
		"assessment":     item.Assessment,
		"orgAssessment":  item.OrgAssessment,
	})
	return r
}

type messageActorJSON struct {
	ID          string `json:"id"`
	UniqueName  string `json:"uniqueName"`
	DisplayName string `json:"displayName"`
	Username    string `json:"username"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Type        string `json:"type"`
}

type reportMessageJSON struct {
	ID         string            `json:"id"`
	Body       string            `json:"body"`
	Message    string            `json:"message"`
	Content    string            `json:"content"`
	Text       string            `json:"text"`
	Internal   bool              `json:"internal"`
	IsInternal bool              `json:"isInternal"`
	CreatedAt  string            `json:"createdAt"`
	SentAt     string            `json:"sentAt"`
	UpdatedAt  string            `json:"updatedAt"`
	SenderID   string            `json:"senderId"`
	SenderRole string            `json:"senderRole"`
	UserRole   string            `json:"userRole"`
	Role       string            `json:"role"`
	Type       string            `json:"type"`
	Sender     *messageActorJSON `json:"sender"`
	User       *messageActorJSON `json:"user"`
	Author     *messageActorJSON `json:"author"`
}

func (c *Client) fetchReportMessages(ctx context.Context, reportID string) ([]reportMessageJSON, bool, error) {
	var all []reportMessageJSON
	for pageNo := 1; pageNo <= maxMessagePages; pageNo++ {
		path := fmt.Sprintf("/reports/%s/messages?page=%d&perPage=%d", url.PathEscape(reportID), pageNo, messagesPageSize)
		var raw json.RawMessage
		if err := c.getJSON(ctx, path, &raw); err != nil {
			if errors.Is(err, ErrAuth) || ctx.Err() != nil {
				return nil, false, err
			}
			if isHTTPStatus(err, 404, 403, 405) {
				if pageNo == 1 {
					return nil, true, nil
				}
				return all, true, nil
			}
			c.log.Debug("issuehunt: messages fetch unavailable", "report", reportID, "page", pageNo, "err", err)
			return nil, false, nil
		}

		items, total, perPage, ok := decodeMessagesPage(raw)
		if !ok {
			c.log.Debug("issuehunt: unexpected messages payload", "report", reportID, "page", pageNo)
			return nil, false, nil
		}
		all = append(all, items...)
		if len(items) == 0 {
			break
		}
		if perPage <= 0 {
			perPage = messagesPageSize
		}
		if total > 0 {
			if (pageNo-1)*perPage+len(items) >= total {
				break
			}
		} else if len(items) < perPage {
			break
		}
	}
	return all, true, nil
}

func decodeMessagesPage(raw json.RawMessage) (items []reportMessageJSON, total, perPage int, ok bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, 0, 0, true
	}
	var direct []reportMessageJSON
	if json.Unmarshal(raw, &direct) == nil {
		return direct, 0, 0, true
	}
	var paged struct {
		Data    []reportMessageJSON `json:"data"`
		Total   int                 `json:"total"`
		Count   int                 `json:"count"`
		PerPage int                 `json:"perPage"`
	}
	if json.Unmarshal(raw, &paged) == nil {
		tot := paged.Total
		if tot == 0 {
			tot = paged.Count
		}
		return paged.Data, tot, paged.PerPage, true
	}
	return nil, 0, 0, false
}

type issueHuntWriteupJSON struct {
	Description    string `json:"description"`
	Body           string `json:"body"`
	Content        string `json:"content"`
	Markdown       string `json:"markdown"`
	PoC            string `json:"poc"`
	ProofOfConcept string `json:"proofOfConcept"`
	Reproduction   string `json:"reproduction"`
	Steps          string `json:"stepsToReproduce"`
	Impact         string `json:"impact"`
}

func (c *Client) fetchReportWriteup(ctx context.Context, reportID string) (body, poc, impact string, ok bool, err error) {
	path := fmt.Sprintf("/reports/%s", url.PathEscape(reportID))
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		if errors.Is(err, ErrAuth) || ctx.Err() != nil {
			return "", "", "", false, err
		}
		if isHTTPStatus(err, 404, 403, 405) {
			return "", "", "", true, nil
		}
		c.log.Debug("issuehunt: writeup fetch unavailable", "report", reportID, "err", err)
		return "", "", "", false, nil
	}
	var flat issueHuntWriteupJSON
	var wrapped struct {
		Data     *issueHuntWriteupJSON `json:"data"`
		Metadata *issueHuntWriteupJSON `json:"metadata"`
		Content  *issueHuntWriteupJSON `json:"content"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		switch {
		case wrapped.Data != nil:
			flat = *wrapped.Data
		case wrapped.Metadata != nil:
			flat = *wrapped.Metadata
		case wrapped.Content != nil:
			flat = *wrapped.Content
		default:
			_ = json.Unmarshal(raw, &flat)
		}
	}
	return firstNonEmpty(flat.Description, flat.Body, flat.Content, flat.Markdown),
		firstNonEmpty(flat.PoC, flat.ProofOfConcept, flat.Reproduction, flat.Steps),
		flat.Impact,
		true, nil
}

func applyReportMessages(r *platform.Report, msgs []reportMessageJSON, userID string, includeBodies bool) {
	if len(msgs) == 0 {
		return
	}
	var events []platform.ReportEvent
	for _, m := range msgs {
		if m.Internal || m.IsInternal {
			continue
		}
		at := parseTime(firstNonEmpty(m.CreatedAt, m.SentAt, m.UpdatedAt))
		if at == nil {
			continue
		}
		actor := messageActorJSON{}
		switch {
		case m.Sender != nil:
			actor = *m.Sender
		case m.User != nil:
			actor = *m.User
		case m.Author != nil:
			actor = *m.Author
		}
		senderID := firstNonEmpty(actor.ID, m.SenderID)
		roleStr := strings.ToLower(firstNonEmpty(actor.Role, actor.Type, m.SenderRole, m.UserRole, m.Role, m.Type))
		author := firstNonEmpty(actor.UniqueName, actor.Username, actor.DisplayName, actor.Name)
		kind, role := classifyIssueHuntMessage(senderID, userID, roleStr)
		body := ""
		if includeBodies {
			body = platform.TrimEventBody(firstNonEmpty(m.Body, m.Message, m.Content, m.Text))
		}
		events = append(events, platform.ReportEvent{
			At:         *at,
			Kind:       kind,
			Author:     author,
			AuthorRole: role,
			Body:       body,
			ExternalID: strings.TrimSpace(m.ID),
		})
	}
	if len(events) == 0 {
		return
	}
	slices.SortStableFunc(events, func(a, b platform.ReportEvent) int {
		return a.At.Compare(b.At)
	})
	r.Events = append(r.Events, events...)
	if len(events) > r.Comments {
		r.Comments = len(events)
	}
	for i := range events {
		at := events[i].At
		if events[i].Kind == platform.EventCommentYou {
			if r.LastHunterActivityAt == nil || at.After(*r.LastHunterActivityAt) {
				t := at
				r.LastHunterActivityAt = &t
			}
		} else {
			if r.LastProgramActivityAt == nil || at.After(*r.LastProgramActivityAt) {
				t := at
				r.LastProgramActivityAt = &t
			}
		}
		if r.LastActivityAt == nil || at.After(*r.LastActivityAt) {
			t := at
			r.LastActivityAt = &t
		}
	}
}

func classifyIssueHuntMessage(senderID, userID, roleStr string) (kind, role string) {
	if (userID != "" && senderID == userID) ||
		roleStr == "researcher" || roleStr == "hunter" || roleStr == "reporter" || roleStr == "user" || roleStr == "you" {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "bot") || strings.Contains(roleStr, "system") {
		return platform.EventCommentProgram, platform.EventRoleBot
	}
	if strings.Contains(roleStr, "triage") || strings.Contains(roleStr, "staff") ||
		strings.Contains(roleStr, "admin") || strings.Contains(roleStr, "moderator") ||
		strings.Contains(roleStr, "issuehunt") {
		return platform.EventCommentProgram, platform.EventRoleTriage
	}
	return platform.EventCommentProgram, platform.EventRoleProgram
}

func effectiveAssessment(item reportJSON, fallbackSev string) (sev string, cvss *float64) {
	for _, a := range []*assessmentJSON{item.OrgAssessment, item.Assessment} {
		if a == nil {
			continue
		}
		if cvss == nil && a.Score != nil && *a.Score > 0 {
			s := *a.Score
			cvss = &s
		}
		if sev == "" {
			sev = mapSeverity(a.Severity)
		}
	}
	if sev == "" {
		sev = fallbackSev
	}
	return sev, cvss
}

func mapReportState(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "new", "checked":
		return platform.ReportNew
	case "unresolved", "triaged":
		return platform.ReportTriaged
	case "accepted":
		return platform.ReportAccepted
	case "resolved":
		return platform.ReportResolved
	case "accepted_risk":
		return platform.ReportAcceptedRisk
	case "informational":
		return platform.ReportInformative
	case "duplicate":
		return platform.ReportDuplicate
	case "out_of_scope":
		return platform.ReportOutOfScope
	case "not_applicable", "not_reproducible", "not_reproducable": //nolint:misspell // IssueHunt API status spelling
		return platform.ReportNotApplicable
	case "spam":
		return platform.ReportSpam
	default:
		return platform.ReportNew
	}
}

func isTerminalReportState(state string) bool {
	switch state {
	case platform.ReportResolved, platform.ReportDuplicate, platform.ReportOutOfScope,
		platform.ReportInformative, platform.ReportNotApplicable, platform.ReportSpam,
		platform.ReportAcceptedRisk:
		return true
	default:
		return false
	}
}

func mapSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return platform.SeverityCritical
	case "high":
		return platform.SeverityHigh
	case "medium":
		return platform.SeverityMedium
	case "low":
		return platform.SeverityLow
	case "none", "informational":
		return platform.SeverityNone
	default:
		return ""
	}
}
