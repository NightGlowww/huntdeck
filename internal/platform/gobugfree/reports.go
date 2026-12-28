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
			detail, ok, err := c.fetchReportDetail(ctx, id, strings.EqualFold(item.Status, "rejected"))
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

	var cvss *float64
	if item.CVSSScore != nil && *item.CVSSScore >= 0 {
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
		LastActivityAt:    updatedAt,
		WaitingOn:         waitingOn,
		Detailed:          false,
		PaymentsKnown:     paymentsKnown,
		Payments:          payments,
		Marker:            fmt.Sprintf("v4|%s|%s|%.2f|%s|%s", item.Status, sev, totalPaid, item.UpdatedAt, item.InfoRequestedAt),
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
		// Keep public status captions separately from parsed destinations.
		// An unfamiliar label must not turn into a decision by default.
		labels := map[string]string{}
		for _, activity := range detail.Activity {
			if id := eventID(activity.ID); id != "" && activity.statusLabel != "" && activity.fromSSR && !isInternalReportNote(activity.Internal, activity.IsInternal, activity.Private || activity.IsPrivate, activity.Visibility, activity.AuthorParty) {
				labels[id] = activity.statusLabel
			}
		}
		if len(labels) > 0 {
			m["statusLabels"] = labels
		}
		if sub := strings.TrimSpace(item.SeveritySubmitted); sub != "" {
			m["claimedSeverity"] = sub
		}
		if sev := strings.TrimSpace(item.Severity); sev != "" {
			m["decidedSeverity"] = sev
		}
		if item.CVSSScore != nil && item.Severity == "" && item.SeveritySubmitted != "" {
			m["claimedCVSS"] = *item.CVSSScore
		}
		if files := attachmentMetadata(detail.Attachments); len(files) > 0 {
			m["attachments"] = files
		}
		setIf := func(k, v string) {
			if strings.TrimSpace(v) != "" {
				m[k] = platform.TrimEventBody(v)
			}
		}
		setIf("assetIdentifier", detail.AssetIdentifier)
		setIf("cwe", detail.CWE)
		setIf("cvssVector", detail.CVSSVector)
		setIf("firstRespondedAt", detail.FirstRespondedAt)
		setIf("infoRequestedAt", detail.InfoRequestedAt)
		setIf("resolvedAt", detail.ResolvedAt)
		setIf("rejectionCategory", detail.RejectionCategory)
		setIf("feedback", detail.Feedback)
		setIf("rejectedAt", detail.RejectedAt)
		setIf("rejectionReason", detail.RejectionReason)
		setIf("triageMode", detail.TriageMode)
		if detail.Points != nil {
			m["points"] = *detail.Points
		}
		if detail.StructuredContent != nil {
			setIf("assetIdentifier", detail.StructuredContent.AssetIdentifier)
			setIf("cwe", detail.StructuredContent.CWE)
			setIf("scopeEntryId", detail.StructuredContent.ScopeEntryID)
			setIf("feedback", detail.StructuredContent.Feedback)
			if submitted := detail.StructuredContent.Submitted; submitted != nil {
				setIf("claimedSeverity", submitted.Severity)
				if submitted.CVSSScore != nil {
					m["claimedCVSS"] = *submitted.CVSSScore
				}
				setIf("claimedVector", submitted.CVSSVector)
			}
			if decided := detail.StructuredContent.Decided; decided != nil {
				setIf("decidedVector", decided.CVSSVector)
				setIf("ratingJustification", decided.Justification)
				if decided.CVSSScore != nil {
					m["decidedCVSS"] = *decided.CVSSScore
				}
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

func mapReportState(status string) (state, waitingOn string) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "new", "draft":
		return platform.ReportNew, "program"
	case "triaging", "reopened", "in_analysis", "in analysis", "in_review", "triaged":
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
