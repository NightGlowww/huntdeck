package gobugfree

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

type reportListJSON struct {
	Items []reportItemJSON `json:"items"`
}

// reportItemJSON captures metadata-only fields from GET /reports.
// HuntDeck NEVER fetches report write-ups (/writeup).
type reportItemJSON struct {
	ID                string   `json:"id"`
	Title             string   `json:"title"`
	OrgSlug           string   `json:"orgSlug"`
	OrgName           string   `json:"orgName"`
	EngagementSlug    string   `json:"engagementSlug"`
	EngagementTitle   string   `json:"engagementTitle"`
	Status            string   `json:"status"`
	Severity          string   `json:"severity"`
	SeveritySubmitted string   `json:"severitySubmitted"`
	CVSSScore         *float64 `json:"cvssScore"`
	SubmittedAt       string   `json:"submittedAt"`
	UpdatedAt         string   `json:"updatedAt"`
}

type payoutItemJSON struct {
	ID              json.RawMessage `json:"id"`
	ReportID        string          `json:"reportId"`
	ReportIDAlt     string          `json:"report_id"`
	ReportTitle     string          `json:"reportTitle"`
	Title           string          `json:"title"`
	OrgSlug         string          `json:"orgSlug"`
	EngagementSlug  string          `json:"engagementSlug"`
	EngagementTitle string          `json:"engagementTitle"`
	OrgName         string          `json:"orgName"`
	ProgramName     string          `json:"programName"`
	ProgramTitle    string          `json:"programTitle"`
	Amount          float64         `json:"amount"`
	Currency        string          `json:"currency"`
	Kind            string          `json:"kind"`
	Type            string          `json:"type"`
	Status          string          `json:"status"`
	AwardedAt       string          `json:"awardedAt"`
	PaidAt          string          `json:"paidAt"`
	CreatedAt       string          `json:"createdAt"`
}

type payoutEntry struct {
	ReportID       string
	Title          string
	OrgSlug        string
	EngagementSlug string
	ProgramName    string
	Payment        platform.ReportPayment
}

// ReportsConfigured implements platform.ReportFetcher.
func (c *Client) ReportsConfigured() bool {
	return c.authenticated()
}

// FetchReports implements platform.ReportFetcher.
// It fetches report metadata from GET /reports?size=100&page=1..N, payout
// metadata from GET /payouts (if exposed), best-effort comments from
// GET /reports/{id}/comments up to maxDetails when markers change, and when
// ReportSyncOptions.IncludeBody is enabled, best-effort write-ups from
// GET /reports/{id}/writeup. Internal notes are never kept.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return false, fmt.Errorf("gobugfree: reports: %w", err)
	}

	payouts, payoutsKnown, err := c.fetchPayouts(ctx)
	if err != nil {
		return false, fmt.Errorf("gobugfree: payouts: %w", err)
	}

	seen := map[string]bool{}
	seenFirst := map[string]bool{}
	var allItems []reportItemJSON

	for pageNo := 1; ; pageNo++ {
		if pageNo > maxPages {
			_ = c.saveReportItems(ctx, allItems, payouts, payoutsKnown, known, maxDetails, save)
			return false, fmt.Errorf("gobugfree: reports exceeded %d pages", maxPages)
		}
		var page reportListJSON
		u := fmt.Sprintf("/reports?size=%d&page=%d", reportPageSize, pageNo)
		if err := c.getJSON(ctx, u, &page); err != nil {
			_ = c.saveReportItems(ctx, allItems, payouts, payoutsKnown, known, maxDetails, save)
			return false, fmt.Errorf("gobugfree: reports page %d: %w", pageNo, err)
		}
		if len(page.Items) == 0 {
			break
		}
		if firstID := strings.TrimSpace(page.Items[0].ID); firstID != "" {
			if seenFirst[firstID] {
				break
			}
			seenFirst[firstID] = true
		}

		for _, item := range page.Items {
			id := strings.TrimSpace(item.ID)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			allItems = append(allItems, item)
		}

		if len(page.Items) < reportPageSize {
			break
		}
	}

	if err := c.saveReportItems(ctx, allItems, payouts, payoutsKnown, known, maxDetails, save); err != nil {
		return false, err
	}
	return true, nil
}

func (c *Client) saveReportItems(ctx context.Context, items []reportItemJSON, payouts []payoutEntry, payoutsKnown bool, known map[string]string, maxDetails int, save platform.ReportsSaver) error {
	if len(items) == 0 {
		return nil
	}
	matched := matchPayouts(items, payouts)
	ordered := slices.Clone(items)
	slices.SortStableFunc(ordered, func(a, b reportItemJSON) int {
		ta, tb := parseTime(a.SubmittedAt), parseTime(b.SubmittedAt)
		switch {
		case ta == nil && tb == nil:
			return 0
		case ta == nil:
			return 1
		case tb == nil:
			return -1
		default:
			return tb.Compare(*ta)
		}
	})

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
	details := 0
	for _, item := range ordered {
		id := strings.TrimSpace(item.ID)
		r := c.convertReport(item, matched[id], payoutsKnown)
		if r.SubmittedAt.IsZero() {
			continue
		}
		if known[r.Key] != r.Marker && details < maxDetails {
			details++
			comments, ok, err := c.fetchReportComments(ctx, id)
			if err != nil {
				_ = flush()
				return err
			}
			if ok {
				applyReportComments(&r, comments, opt.IncludeComments)
				r.Detailed = true
			}
			if opt.IncludeBody {
				body, poc, impact, wok, werr := c.fetchReportWriteup(ctx, id)
				if werr != nil {
					_ = flush()
					return werr
				}
				if wok {
					r.Body = platform.TrimReportBody(body)
					r.PoC = platform.TrimReportBody(poc)
					r.Impact = platform.TrimReportBody(impact)
					r.BodySynced = true
				}
			}
		}
		batch = append(batch, r)
		if len(batch) >= 25 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

func matchPayouts(items []reportItemJSON, payouts []payoutEntry) map[string][]platform.ReportPayment {
	out := map[string][]platform.ReportPayment{}
	matchedByID := map[string]bool{}

	for _, pe := range payouts {
		if pe.ReportID != "" {
			out[pe.ReportID] = append(out[pe.ReportID], pe.Payment)
			matchedByID[pe.ReportID] = true
		}
	}

	for _, pe := range payouts {
		if pe.ReportID != "" || pe.Title == "" {
			continue
		}
		hasProg := (pe.OrgSlug != "" && pe.EngagementSlug != "") || pe.ProgramName != ""

		var scoped []string
		var unmatched []string
		for _, it := range items {
			id := strings.TrimSpace(it.ID)
			if id == "" || strings.TrimSpace(it.Title) != pe.Title {
				continue
			}
			if hasProg && !payoutMatchesProgram(pe, it) {
				continue
			}
			scoped = append(scoped, id)
			if !matchedByID[id] {
				unmatched = append(unmatched, id)
			}
		}
		if len(unmatched) == 1 {
			id := unmatched[0]
			out[id] = append(out[id], pe.Payment)
		} else if hasProg && len(scoped) == 1 {
			id := scoped[0]
			out[id] = append(out[id], pe.Payment)
		}
	}
	return out
}

func payoutMatchesProgram(pe payoutEntry, it reportItemJSON) bool {
	if pe.OrgSlug != "" && pe.EngagementSlug != "" {
		return strings.EqualFold(strings.TrimSpace(it.OrgSlug), pe.OrgSlug) &&
			strings.EqualFold(strings.TrimSpace(it.EngagementSlug), pe.EngagementSlug)
	}
	if pe.ProgramName != "" {
		return strings.EqualFold(strings.TrimSpace(it.EngagementTitle), pe.ProgramName) ||
			strings.EqualFold(strings.TrimSpace(it.OrgName), pe.ProgramName)
	}
	return false
}

func (c *Client) fetchPayouts(ctx context.Context) ([]payoutEntry, bool, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/payouts", &raw); err != nil {
		if errors.Is(err, errNotFound) {
			return nil, false, nil
		}
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 403 {
			return nil, false, nil
		}
		return nil, false, err
	}

	items := decodePayoutItems(raw)
	entries := make([]payoutEntry, 0, len(items))
	for i, it := range items {
		if it.Amount <= 0 {
			continue
		}
		cur := strings.ToUpper(strings.TrimSpace(it.Currency))
		if cur == "" {
			cur = "CHF"
		}
		kind := strings.ToLower(firstNonEmpty(it.Kind, it.Type, "bounty"))
		ref := strings.Trim(strings.TrimSpace(string(it.ID)), `"`)
		if ref == "" {
			ref = fmt.Sprintf("payout-%d", i+1)
		}
		awardedAt := parseTime(firstNonEmpty(it.AwardedAt, it.PaidAt, it.CreatedAt))
		paidAt := parseTime(it.PaidAt)
		var aw time.Time
		if awardedAt != nil {
			aw = *awardedAt
		}
		entries = append(entries, payoutEntry{
			ReportID:       firstNonEmpty(it.ReportID, it.ReportIDAlt),
			Title:          firstNonEmpty(it.ReportTitle, it.Title),
			OrgSlug:        strings.TrimSpace(it.OrgSlug),
			EngagementSlug: strings.TrimSpace(it.EngagementSlug),
			ProgramName:    firstNonEmpty(it.ProgramName, it.ProgramTitle, it.EngagementTitle, it.OrgName),
			Payment: platform.ReportPayment{
				Ref:       ref,
				Kind:      kind,
				Amount:    it.Amount,
				Currency:  cur,
				AwardedAt: aw,
				PaidAt:    paidAt,
				Status:    strings.TrimSpace(it.Status),
			},
		})
	}
	return entries, true, nil
}

func decodePayoutItems(raw json.RawMessage) []payoutItemJSON {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var direct []payoutItemJSON
	if json.Unmarshal(raw, &direct) == nil {
		return direct
	}
	var wrapped struct {
		Items []payoutItemJSON `json:"items"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		return wrapped.Items
	}
	return nil
}

func (c *Client) convertReport(item reportItemJSON, payments []platform.ReportPayment, paymentsKnown bool) platform.Report {
	id := strings.TrimSpace(item.ID)
	orgSlug := strings.TrimSpace(item.OrgSlug)
	engSlug := strings.TrimSpace(item.EngagementSlug)

	progHandle := ""
	if orgSlug != "" && engSlug != "" {
		progHandle = makeHandle(orgSlug, engSlug)
	}
	progName := firstNonEmpty(item.EngagementTitle, item.OrgName, engSlug)
	if progName == "" && progHandle != "" {
		if m, ok := c.getMeta(progHandle); ok && m.Title != "" {
			progName = m.Title
		}
	}

	state, waitingOn := mapReportState(item.Status)
	sev := mapReportSeverity(item.Severity)
	subSev := mapReportSeverity(item.SeveritySubmitted)

	submittedAt := parseTime(item.SubmittedAt)
	updatedAt := parseTime(item.UpdatedAt)

	var firstBountyAt *time.Time
	totalPaid := 0.0
	for i := range payments {
		totalPaid += payments[i].Amount
		if !payments[i].AwardedAt.IsZero() && (firstBountyAt == nil || payments[i].AwardedAt.Before(*firstBountyAt)) {
			t := payments[i].AwardedAt
			firstBountyAt = &t
		}
	}
	if firstBountyAt != nil {
		for i := range payments {
			if payments[i].AwardedAt.IsZero() {
				payments[i].AwardedAt = *firstBountyAt
			}
		}
	} else if len(payments) > 0 && updatedAt != nil {
		t := *updatedAt
		firstBountyAt = &t
		for i := range payments {
			if payments[i].AwardedAt.IsZero() {
				payments[i].AwardedAt = t
			}
		}
	}

	var closedAt *time.Time
	if isTerminalReportState(state) && updatedAt != nil {
		closedAt = updatedAt
	}

	var cvss *float64
	if item.CVSSScore != nil && *item.CVSSScore > 0 {
		v := *item.CVSSScore
		cvss = &v
	}

	r := platform.Report{
		Key:               id,
		ProgramHandle:     progHandle,
		ProgramName:       progName,
		Title:             strings.TrimSpace(item.Title),
		URL:               c.base.String() + "/reports/" + url.PathEscape(id),
		State:             state,
		RawState:          strings.TrimSpace(item.Status),
		Severity:          sev,
		SubmittedSeverity: subSev,
		SeverityChanged:   subSev != "" && sev != "" && subSev != sev,
		CVSS:              cvss,
		FirstBountyAt:     firstBountyAt,
		ClosedAt:          closedAt,
		LastActivityAt:    updatedAt,
		WaitingOn:         waitingOn,
		Detailed:          false,
		PaymentsKnown:     paymentsKnown,
		Payments:          payments,
		Marker:            fmt.Sprintf("%s|%s|%.2f|%s", item.Status, sev, totalPaid, item.UpdatedAt),
	}
	if submittedAt != nil {
		r.SubmittedAt = *submittedAt
	}

	// Allow-list metadata fields only (never write-ups).
	r.Raw, _ = json.Marshal(map[string]any{
		"id":                id,
		"orgSlug":           orgSlug,
		"engagementSlug":    engSlug,
		"status":            item.Status,
		"severity":          item.Severity,
		"severitySubmitted": item.SeveritySubmitted,
		"cvssScore":         item.CVSSScore,
		"submittedAt":       item.SubmittedAt,
		"updatedAt":         item.UpdatedAt,
	})
	return r
}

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

type reportCommentJSON struct {
	ID         json.RawMessage   `json:"id"`
	Body       string            `json:"body"`
	Comment    string            `json:"comment"`
	Message    string            `json:"message"`
	Content    string            `json:"content"`
	Text       string            `json:"text"`
	Internal   bool              `json:"internal"`
	IsInternal bool              `json:"isInternal"`
	Private    bool              `json:"private"`
	Visibility string            `json:"visibility"`
	Role       string            `json:"role"`
	AuthorRole string            `json:"authorRole"`
	UserRole   string            `json:"userRole"`
	Type       string            `json:"type"`
	CreatedAt  string            `json:"createdAt"`
	Created    string            `json:"created_at"`
	UpdatedAt  string            `json:"updatedAt"`
	Author     *commentActorJSON `json:"author"`
	User       *commentActorJSON `json:"user"`
	CreatedBy  *commentActorJSON `json:"createdBy"`
}

func (c *Client) fetchReportComments(ctx context.Context, reportID string) ([]reportCommentJSON, bool, error) {
	path := fmt.Sprintf("/reports/%s/comments", url.PathEscape(reportID))
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return nil, false, err
		}
		if errors.Is(err, errNotFound) {
			return nil, true, nil
		}
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == 403 || ae.Status == 404 || ae.Status == 405) {
			return nil, true, nil
		}
		c.log.Debug("gobugfree: comments fetch unavailable", "report", reportID, "err", err)
		return nil, false, nil
	}
	items, ok := decodeCommentItems(raw)
	if !ok {
		c.log.Debug("gobugfree: unexpected comments payload", "report", reportID)
		return nil, false, nil
	}
	return items, true, nil
}

func decodeCommentItems(raw json.RawMessage) ([]reportCommentJSON, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, true
	}
	var direct []reportCommentJSON
	if json.Unmarshal(raw, &direct) == nil {
		return direct, true
	}
	var wrapped struct {
		Items    []reportCommentJSON `json:"items"`
		Data     []reportCommentJSON `json:"data"`
		Comments []reportCommentJSON `json:"comments"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		switch {
		case wrapped.Items != nil:
			return wrapped.Items, true
		case wrapped.Data != nil:
			return wrapped.Data, true
		case wrapped.Comments != nil:
			return wrapped.Comments, true
		default:
			return nil, true
		}
	}
	return nil, false
}

type reportWriteupJSON struct {
	Description         string `json:"description"`
	Body                string `json:"body"`
	Writeup             string `json:"writeup"`
	Content             string `json:"content"`
	Markdown            string `json:"markdown"`
	PoC                 string `json:"poc"`
	ProofOfConcept      string `json:"proofOfConcept"`
	ProofOfConceptSnake string `json:"proof_of_concept"`
	Reproduction        string `json:"reproduction"`
	Steps               string `json:"steps"`
	Impact              string `json:"impact"`
}

func (c *Client) fetchReportWriteup(ctx context.Context, reportID string) (body, poc, impact string, ok bool, err error) {
	path := fmt.Sprintf("/reports/%s/writeup", url.PathEscape(reportID))
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return "", "", "", false, err
		}
		if errors.Is(err, errNotFound) {
			return "", "", "", true, nil
		}
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == 403 || ae.Status == 404 || ae.Status == 405) {
			return "", "", "", true, nil
		}
		c.log.Debug("gobugfree: writeup fetch unavailable", "report", reportID, "err", err)
		return "", "", "", false, nil
	}
	var flat reportWriteupJSON
	var wrapped struct {
		Data    *reportWriteupJSON `json:"data"`
		Writeup *reportWriteupJSON `json:"writeup"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		switch {
		case wrapped.Data != nil:
			flat = *wrapped.Data
		case wrapped.Writeup != nil:
			flat = *wrapped.Writeup
		default:
			_ = json.Unmarshal(raw, &flat)
		}
	}
	return firstNonEmpty(flat.Description, flat.Body, flat.Writeup, flat.Content, flat.Markdown),
		firstNonEmpty(flat.PoC, flat.ProofOfConcept, flat.ProofOfConceptSnake, flat.Reproduction, flat.Steps),
		flat.Impact,
		true, nil
}

func applyReportComments(r *platform.Report, comments []reportCommentJSON, includeBodies bool) {
	if len(comments) == 0 {
		return
	}
	var events []platform.ReportEvent
	for _, cm := range comments {
		if cm.Internal || cm.IsInternal || cm.Private ||
			strings.EqualFold(strings.TrimSpace(cm.Visibility), "internal") ||
			strings.EqualFold(strings.TrimSpace(cm.Visibility), "private") {
			continue
		}
		at := parseTime(firstNonEmpty(cm.CreatedAt, cm.Created, cm.UpdatedAt))
		if at == nil {
			continue
		}
		actor := commentActorJSON{}
		switch {
		case cm.Author != nil:
			actor = *cm.Author
		case cm.User != nil:
			actor = *cm.User
		case cm.CreatedBy != nil:
			actor = *cm.CreatedBy
		}
		author := firstNonEmpty(actor.Username, actor.Handle, actor.DisplayName, actor.Name)
		roleStr := strings.ToLower(firstNonEmpty(cm.AuthorRole, cm.UserRole, cm.Role, actor.Role, actor.Type, cm.Type))
		kind, role := classifyCommentRole(actor, roleStr)
		body := ""
		if includeBodies {
			body = platform.TrimEventBody(firstNonEmpty(cm.Body, cm.Comment, cm.Message, cm.Content, cm.Text))
		}
		extID := strings.Trim(strings.TrimSpace(string(cm.ID)), `"`)
		if extID == "null" {
			extID = ""
		}
		events = append(events, platform.ReportEvent{
			At:         *at,
			Kind:       kind,
			Author:     author,
			AuthorRole: role,
			Body:       body,
			ExternalID: extID,
		})
	}
	if len(events) == 0 {
		return
	}
	slices.SortStableFunc(events, func(a, b platform.ReportEvent) int {
		return a.At.Compare(b.At)
	})
	r.Events = append(r.Events, events...)
	r.Comments = len(events)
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

func classifyCommentRole(actor commentActorJSON, roleStr string) (kind, role string) {
	if (actor.IsResearcher != nil && *actor.IsResearcher) ||
		roleStr == "researcher" || roleStr == "hunter" || roleStr == "reporter" ||
		roleStr == "author" || roleStr == "submitter" || roleStr == "you" {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "bot") || strings.Contains(roleStr, "system") {
		return platform.EventCommentProgram, platform.EventRoleBot
	}
	if strings.Contains(roleStr, "triage") {
		return platform.EventCommentProgram, platform.EventRoleTriage
	}
	if (actor.IsStaff != nil && *actor.IsStaff) ||
		strings.Contains(roleStr, "staff") || strings.Contains(roleStr, "admin") ||
		strings.Contains(roleStr, "moderator") || strings.Contains(roleStr, "gobugfree") {
		return platform.EventCommentProgram, platform.EventRoleStaff
	}
	return platform.EventCommentProgram, platform.EventRoleProgram
}

func mapReportState(status string) (state, waitingOn string) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "new", "draft":
		return platform.ReportNew, "program"
	case "triaging", "reopened":
		return platform.ReportTriaged, "program"
	case "validated", "accepted":
		return platform.ReportAccepted, "program"
	case "fixed", "closed", "resolved":
		return platform.ReportResolved, ""
	case "duplicate":
		return platform.ReportDuplicate, ""
	case "out_of_scope":
		return platform.ReportOutOfScope, ""
	case "informative":
		return platform.ReportInformative, ""
	case "spam":
		return platform.ReportSpam, ""
	case "accepted_risk":
		return platform.ReportAcceptedRisk, ""
	case "rejected":
		return platform.ReportNotApplicable, ""
	default:
		return platform.ReportNew, ""
	}
}

func isTerminalReportState(state string) bool {
	switch state {
	case platform.ReportResolved, platform.ReportDuplicate, platform.ReportOutOfScope,
		platform.ReportInformative, platform.ReportNotApplicable, platform.ReportSpam, platform.ReportAcceptedRisk:
		return true
	default:
		return false
	}
}

func mapReportSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none", "info", "informational":
		return platform.SeverityNone
	case "low":
		return platform.SeverityLow
	case "medium":
		return platform.SeverityMedium
	case "high":
		return platform.SeverityHigh
	case "critical":
		return platform.SeverityCritical
	default:
		return ""
	}
}
