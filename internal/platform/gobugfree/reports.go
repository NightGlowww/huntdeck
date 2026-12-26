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

type reportListJSON struct {
	Items []reportItemJSON `json:"items"`
}

// reportItemJSON captures metadata-only fields from GET /reports.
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
	InfoRequestedAt   string   `json:"infoRequestedAt"`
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
// metadata from GET /payouts (if exposed), and report detail (timeline,
// comments, milestones, and opt-in write-up when IncludeBody is enabled) from
// GET /reports/{id} (with SSR HTML fallback) up to maxDetails when markers
// change. Internal notes are never kept.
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

	var pages platform.ReportPages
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
		more, err := platform.CheckReportPage(&pages, page.Items, func(r reportItemJSON) string { return r.ID }, platform.ReportPageInfo{PerPage: reportPageSize})
		if err != nil {
			return false, errors.Join(fmt.Errorf("gobugfree: reports page %d: %w", pageNo, err), c.saveReportItems(ctx, allItems, payouts, payoutsKnown, known, maxDetails, save))
		}
		allItems = append(allItems, page.Items...)
		if !more {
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
	var listErr error
	for _, item := range ordered {
		id := strings.TrimSpace(item.ID)
		r := c.convertReport(item, matched[id], payoutsKnown)
		if r.SubmittedAt.IsZero() {
			listErr = errors.New("gobugfree: invalid submitted report")
			continue
		}
		if known[r.Key] != r.Marker && details < maxDetails {
			details++
			detail, ok, err := c.fetchReportDetail(ctx, id)
			if err != nil {
				_ = flush()
				return err
			}
			if ok {
				c.applyReportDetail(&r, item, detail, opt)
			}
		}
		batch = append(batch, r)
		if len(batch) >= 25 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return errors.Join(listErr, flush())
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
	if (strings.TrimSpace(item.InfoRequestedAt) != "" && !isTerminalReportState(state)) ||
		strings.EqualFold(strings.TrimSpace(item.Status), "needs_more_info") ||
		strings.EqualFold(strings.TrimSpace(item.Status), "info_requested") {
		waitingOn = "you"
	}
	decidedSev := mapReportSeverity(item.Severity)
	subSev := mapReportSeverity(item.SeveritySubmitted)
	sev := decidedSev
	if sev == "" && subSev != "" && isOpenOrValidReportState(state) {
		sev = subSev
	}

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
		SeverityChanged:   subSev != "" && decidedSev != "" && subSev != decidedSev,
		CVSS:              cvss,
		FirstBountyAt:     firstBountyAt,
		ClosedAt:          closedAt,
		LastActivityAt:    updatedAt,
		WaitingOn:         waitingOn,
		Detailed:          false,
		PaymentsKnown:     paymentsKnown,
		Payments:          payments,
		Marker:            fmt.Sprintf("v2|%s|%s|%.2f|%s|%s", item.Status, sev, totalPaid, item.UpdatedAt, item.InfoRequestedAt),
	}
	if submittedAt != nil {
		r.SubmittedAt = *submittedAt
	}

	// Allow-list metadata fields only (never write-ups).
	r.Raw = marshalReportRaw(item, nil)
	return r
}

func marshalReportRaw(item reportItemJSON, detail *reportDetailJSON) json.RawMessage {
	m := map[string]any{
		"id":                strings.TrimSpace(item.ID),
		"orgSlug":           strings.TrimSpace(item.OrgSlug),
		"engagementSlug":    strings.TrimSpace(item.EngagementSlug),
		"status":            item.Status,
		"severity":          item.Severity,
		"severitySubmitted": item.SeveritySubmitted,
		"cvssScore":         item.CVSSScore,
		"submittedAt":       item.SubmittedAt,
		"updatedAt":         item.UpdatedAt,
	}
	if strings.TrimSpace(item.InfoRequestedAt) != "" {
		m["infoRequestedAt"] = item.InfoRequestedAt
	}
	if detail != nil {
		setIf := func(k, v string) {
			if strings.TrimSpace(v) != "" {
				m[k] = v
			}
		}
		setIf("assetIdentifier", detail.AssetIdentifier)
		setIf("cwe", detail.CWE)
		setIf("cvssVector", detail.CVSSVector)
		setIf("firstRespondedAt", detail.FirstRespondedAt)
		setIf("infoRequestedAt", detail.InfoRequestedAt)
		setIf("resolvedAt", detail.ResolvedAt)
		setIf("rejectionCategory", detail.RejectionCategory)
		setIf("rejectionReason", detail.RejectionReason)
		setIf("triageMode", detail.TriageMode)
		if detail.Points != nil {
			m["points"] = *detail.Points
		}
		if detail.StructuredContent != nil {
			setIf("assetIdentifier", detail.StructuredContent.AssetIdentifier)
			setIf("cwe", detail.StructuredContent.CWE)
			setIf("scopeEntryId", detail.StructuredContent.ScopeEntryID)
			if detail.StructuredContent.Decided != nil {
				if detail.StructuredContent.Decided.Severity != "" {
					m["decidedSeverity"] = detail.StructuredContent.Decided.Severity
				}
				if detail.StructuredContent.Decided.CVSSScore != nil {
					m["cvssScore"] = detail.StructuredContent.Decided.CVSSScore
				}
			}
		}
	}
	b, _ := json.Marshal(m)
	return b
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
	ID          json.RawMessage `json:"id"`
	Kind        string          `json:"kind"`
	At          string          `json:"at"`
	CreatedAt   string          `json:"createdAt"`
	Author      flexibleActor   `json:"author"`
	AuthorParty string          `json:"authorParty"`
	Body        string          `json:"body"`
	From        string          `json:"from"`
	To          string          `json:"to"`
	Visibility  string          `json:"visibility"`
	Internal    bool            `json:"internal"`
	IsInternal  bool            `json:"isInternal"`
	Private     bool            `json:"private"`
	fromSSR     bool
}

type reportStatusHistoryJSON struct {
	From string `json:"from"`
	To   string `json:"to"`
	At   string `json:"at"`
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

func (c *Client) fetchReportDetail(ctx context.Context, reportID string) (reportDetailJSON, bool, error) {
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
			if parsed, ok := parseReportDetailHTML(body); ok {
				return parsed, true, nil
			}
		}
		c.log.Debug("gobugfree: report detail fetch unavailable", "report", reportID, "err", err)
		return reportDetailJSON{}, false, nil
	}

	if !hasReportDetailContent(detail) {
		if body, herr := c.getHTMLNoRefuse(ctx, path); herr == nil && len(body) > 0 {
			if parsed, ok := parseReportDetailHTML(body); ok {
				mergeReportDetail(&detail, parsed)
			}
		}
	}
	return detail, true, nil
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
			if sc.Decided.CVSSScore != nil && *sc.Decided.CVSSScore > 0 {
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
	if r.CVSS == nil && detail.CVSSScore != nil && *detail.CVSSScore > 0 {
		v := *detail.CVSSScore
		r.CVSS = &v
	}

	if strings.TrimSpace(detail.InfoRequestedAt) != "" && !isTerminalReportState(r.State) {
		r.WaitingOn = "you"
	}
	if resAt := parseTime(detail.ResolvedAt); resAt != nil {
		r.ClosedAt = resAt
	}

	stateEvents, hadSubmitted := buildStateEvents(r, detail)
	commentEvents := c.buildCommentEvents(r, detail, opt.IncludeComments)

	r.Comments = len(commentEvents)

	var earliestProgramComment *time.Time
	for i := range commentEvents {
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
			To:         firstNonEmpty(r.RawState, "new"),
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

	if opt.IncludeBody {
		bodyText, pocText, impactText := assembleReportWriteup(detail)
		r.Body = platform.TrimReportBody(bodyText)
		r.PoC = platform.TrimReportBody(pocText)
		r.Impact = platform.TrimReportBody(impactText)
		r.BodySynced = true
	} else {
		r.Body = ""
		r.PoC = ""
		r.Impact = ""
		r.BodySynced = false
	}

	r.Raw = marshalReportRaw(item, &detail)
}

func buildStateEvents(r *platform.Report, detail reportDetailJSON) (events []platform.ReportEvent, hadSubmitted bool) {
	for i, sh := range detail.StatusHistory {
		at := parseTime(sh.At)
		if at == nil {
			continue
		}
		to := strings.TrimSpace(sh.To)
		events = append(events, platform.ReportEvent{
			At:         *at,
			Kind:       platform.EventState,
			From:       strings.TrimSpace(sh.From),
			To:         to,
			ExternalID: fmt.Sprintf("status:%d:%s", i, strings.TrimSpace(sh.At)),
		})
		if isTriagedStatus(to) && (r.TriagedAt == nil || at.Before(*r.TriagedAt)) {
			t := *at
			r.TriagedAt = &t
		}
	}
	for i, act := range detail.Activity {
		k := strings.ToLower(strings.TrimSpace(act.Kind))
		if k == "submitted" {
			hadSubmitted = true
		}
		if len(detail.StatusHistory) > 0 {
			continue
		}
		if k != "transition" && k != "status" && k != "submitted" {
			continue
		}
		atStr := firstNonEmpty(act.At, act.CreatedAt)
		at := parseTime(atStr)
		if at == nil && act.fromSSR && !r.SubmittedAt.IsZero() {
			t := r.SubmittedAt
			at = &t
		}
		if at == nil {
			continue
		}
		to := firstNonEmpty(act.To, r.RawState, "new")
		extID := strings.Trim(strings.TrimSpace(string(act.ID)), `"`)
		if extID == "" || extID == "null" {
			if k == "submitted" {
				extID = "submitted:0"
			} else {
				extID = fmt.Sprintf("activity:%d:%s", i, atStr)
			}
		}
		events = append(events, platform.ReportEvent{
			At:         *at,
			Kind:       platform.EventState,
			From:       strings.TrimSpace(act.From),
			To:         to,
			ExternalID: extID,
		})
		if k != "submitted" && isTriagedStatus(to) && (r.TriagedAt == nil || at.Before(*r.TriagedAt)) {
			t := *at
			r.TriagedAt = &t
		}
	}
	if len(events) == 0 && !r.SubmittedAt.IsZero() && hadSubmitted {
		events = append(events, platform.ReportEvent{
			At:         r.SubmittedAt,
			Kind:       platform.EventState,
			To:         firstNonEmpty(r.RawState, "new"),
			ExternalID: "submitted:0",
		})
	}
	return events, hadSubmitted
}

func isTriagedStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "triaging", "triaged", "validated", "accepted":
		return true
	default:
		return false
	}
}

func (c *Client) buildCommentEvents(r *platform.Report, detail reportDetailJSON, includeBodies bool) []platform.ReportEvent {
	var events []platform.ReportEvent
	account := c.Account()

	if len(detail.Comments) > 0 {
		for _, cm := range detail.Comments {
			if isInternalReportNote(cm.Internal, cm.IsInternal, cm.Private, cm.Visibility, cm.AuthorParty) {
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
		return events
	}

	for i, act := range detail.Activity {
		k := strings.ToLower(strings.TrimSpace(act.Kind))
		if k != "comment" && k != "message" {
			continue
		}
		if isInternalReportNote(act.Internal, act.IsInternal, act.Private, act.Visibility, act.AuthorParty) {
			continue
		}
		at := parseTime(firstNonEmpty(act.At, act.CreatedAt))
		if at == nil && act.fromSSR && !r.SubmittedAt.IsZero() {
			t := r.SubmittedAt
			at = &t
		}
		if at == nil {
			continue
		}
		author := act.Author.Name
		roleStr := strings.ToLower(firstNonEmpty(act.AuthorParty, act.Author.Role))
		kind, role := classifyDetailRole(act.Author, roleStr, author, account)
		body := ""
		if includeBodies {
			body = platform.TrimEventBody(act.Body)
		}
		extID := strings.Trim(strings.TrimSpace(string(act.ID)), `"`)
		if extID == "" || extID == "null" {
			extID = fmt.Sprintf("activity-comment:%d", i)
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
	return events
}

func isInternalReportNote(internal, isInternal, private bool, visibility, authorParty string) bool {
	if internal || isInternal || private {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(visibility)) {
	case "internal", "private", "researcher_internal":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(authorParty)) {
	case "internal", "researcher_internal":
		return true
	}
	return false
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

func mapReportState(status string) (state, waitingOn string) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "new", "draft":
		return platform.ReportNew, "program"
	case "triaging", "reopened":
		return platform.ReportTriaged, "program"
	case "needs_more_info", "info_requested":
		return platform.ReportTriaged, "you"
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

func isOpenOrValidReportState(state string) bool {
	switch state {
	case platform.ReportNew, platform.ReportTriaged, platform.ReportAccepted,
		platform.ReportResolved, platform.ReportAcceptedRisk:
		return true
	default:
		return false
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
