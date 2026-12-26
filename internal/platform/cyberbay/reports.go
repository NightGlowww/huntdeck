package cyberbay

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

type reportListResp struct {
	Hits       []json.RawMessage `json:"hits"`
	Reports    []json.RawMessage `json:"reports"`
	Items      []json.RawMessage `json:"items"`
	Data       []json.RawMessage `json:"data"`
	Limit      flexInt           `json:"limit"`
	Offset     flexInt           `json:"offset"`
	Total      flexInt           `json:"total"`
	TotalHits  flexInt           `json:"totalHits"`
	Pagination *paginationJSON   `json:"pagination"`
}

type amountSnapshotJSON struct {
	Amount     flexFloat `json:"amount"`
	Bounty     flexFloat `json:"bounty"`
	PaidAmount flexFloat `json:"paidAmount"`
	Reward     flexFloat `json:"reward"`
	Currency   string    `json:"currency"`
	Low        flexFloat `json:"low"`
	Medium     flexFloat `json:"medium"`
	High       flexFloat `json:"high"`
	Critical   flexFloat `json:"critical"`
}

type reportItemJSON struct {
	ReportID          string          `json:"reportId"`
	ID                string          `json:"id"`
	BountyID          string          `json:"bountyId"`
	BountyName        string          `json:"bountyName"`
	ProgramName       string          `json:"programName"`
	BountyDescription string          `json:"bountyDescription"`
	CorporateName     string          `json:"corporateName"`
	Corporate         *corporateJSON  `json:"corporate"`
	Title             string          `json:"title"`
	Name              string          `json:"name"`
	Status            string          `json:"status"`
	Severity          string          `json:"severity"`
	SubmittedSeverity string          `json:"submittedSeverity"`
	InitialSeverity   string          `json:"initialSeverity"`
	ReporterSeverity  string          `json:"reporterSeverity"`
	CVSSScore         *flexFloat      `json:"cvssScore"`
	CVSS              *flexFloat      `json:"cvss"`
	SubmittedAt8601   string          `json:"submittedAt8601"`
	CreatedAt8601     string          `json:"createdAt8601"`
	SubmittedAt       string          `json:"submittedAt"`
	CreatedAt         string          `json:"createdAt"`
	UpdatedAt8601     string          `json:"updatedAt8601"`
	UpdatedAt         string          `json:"updatedAt"`
	TriagedAt8601     string          `json:"triagedAt8601"`
	ClosedAt8601      string          `json:"closedAt8601"`
	ResolvedAt8601    string          `json:"resolvedAt8601"`
	UniqueIssueID     string          `json:"uniqueIssueId"`
	Currency          string          `json:"currency"`
	AmountSnapshot    json.RawMessage `json:"amountSnapshot"`
	BountyAmount      flexFloat       `json:"bountyAmount"`
	PaidBounty        flexFloat       `json:"paidBounty"`
	Unread            bool            `json:"unread"`
	CommentsCount     flexInt         `json:"commentsCount"`
	Body              string          `json:"body"`
	Description       string          `json:"description"`
	PoC               string          `json:"poc"`
	ProofOfConcept    string          `json:"proofOfConcept"`
	StepsToReproduce  string          `json:"stepsToReproduce"`
	Impact            string          `json:"impact"`
}

type paymentTransactionJSON struct {
	TransactionID string `json:"transactionId"`
	ID            string `json:"id"`
	ReportID      string `json:"reportId"`
	ReportIDAlt   string `json:"report_id"`
	Report        *struct {
		ReportID string `json:"reportId"`
		ID       string `json:"id"`
	} `json:"report"`
	Amount        flexFloat `json:"amount"`
	NetAmount     flexFloat `json:"netAmount"`
	BountyAmount  flexFloat `json:"bountyAmount"`
	Currency      string    `json:"currency"`
	Type          string    `json:"type"`
	Kind          string    `json:"kind"`
	Status        string    `json:"status"`
	AwardedAt8601 string    `json:"awardedAt8601"`
	CreatedAt8601 string    `json:"createdAt8601"`
	AwardedAt     string    `json:"awardedAt"`
	CreatedAt     string    `json:"createdAt"`
	PaidAt8601    string    `json:"paidAt8601"`
	PaidAt        string    `json:"paidAt"`
}

// ReportsConfigured implements platform.ReportFetcher.
func (c *Client) ReportsConfigured() bool {
	return c.authenticated()
}

// FetchReports implements platform.ReportFetcher.
// It paginates GET /bountyservice/reports?only=all&limit=15&offset=%d and
// GET /rewardservice/payment/transactions, and for reports whose Marker changed
// (up to maxDetails), fetches /bountyservice/reports/{id}/comments and
// /bountyservice/uniqueissues/{uniqueIssueId}. Write-up fields (Body, PoC,
// Impact, BodySynced=true) are populated ONLY when ReportSyncOptions.IncludeBody
// is true.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return false, fmt.Errorf("cyberbay: reports: %w", err)
	}
	if c.currentUserID() == "" {
		if _, err := c.sessionCheck(ctx); err != nil {
			return false, fmt.Errorf("cyberbay: reports account check: %w", err)
		}
	}

	txByReport, paymentsKnown, err := c.fetchPaymentTransactions(ctx)
	if err != nil {
		return false, fmt.Errorf("cyberbay: payment transactions: %w", err)
	}

	var allItems []reportItemJSON
	var pages platform.ReportPages
	offset := 0
	var listErr error

	for pageNo := 1; ; pageNo++ {
		if pageNo > maxPages {
			listErr = fmt.Errorf("cyberbay: reports exceeded %d pages", maxPages)
			break
		}
		path := fmt.Sprintf("/bountyservice/reports?only=all&limit=%d&offset=%d", pageLimit, offset)
		var page reportListResp
		if err := c.getJSON(ctx, path, &page); err != nil {
			listErr = fmt.Errorf("cyberbay: reports offset %d: %w", offset, err)
			break
		}
		rawItems := firstNonEmptyRawSlice(page.Hits, page.Reports, page.Items, page.Data)
		var decoded []reportItemJSON
		if page.Hits != nil || page.Reports != nil || page.Items != nil || page.Data != nil {
			decoded = make([]reportItemJSON, 0, len(rawItems))
		}
		for i, raw := range rawItems {
			var it reportItemJSON
			if err := json.Unmarshal(raw, &it); err != nil {
				listErr = fmt.Errorf("cyberbay: decode report at offset %d index %d: %w", offset, i, err)
				break
			}
			decoded = append(decoded, it)
		}
		if listErr != nil {
			break
		}
		offset += len(rawItems)
		total := firstNonZeroInt(page.Total.Int(), page.TotalHits.Int())
		if total == 0 && page.Pagination != nil {
			total = page.Pagination.Total.Int()
		}
		size := page.Limit.Int()
		if size <= 0 {
			size = pageLimit
		}
		more, err := platform.CheckReportPage(&pages, decoded, func(it reportItemJSON) string { return firstNonEmpty(it.ReportID, it.ID) }, platform.ReportPageInfo{Total: total, PerPage: size})
		if err != nil {
			listErr = fmt.Errorf("cyberbay: reports page %d: %w", pageNo, err)
			break
		}
		allItems = append(allItems, decoded...)
		if !more {
			break
		}
	}

	if err := c.saveReportItems(ctx, allItems, txByReport, paymentsKnown, known, maxDetails, save); err != nil {
		return false, err
	}
	if listErr != nil {
		return false, listErr
	}
	return true, nil
}

func (c *Client) saveReportItems(ctx context.Context, items []reportItemJSON, txByReport map[string][]platform.ReportPayment, paymentsKnown bool, known map[string]string, maxDetails int, save platform.ReportsSaver) error {
	if len(items) == 0 {
		return nil
	}

	ordered := slices.Clone(items)
	slices.SortStableFunc(ordered, func(a, b reportItemJSON) int {
		ta := parseTime(firstNonEmpty(a.SubmittedAt8601, a.CreatedAt8601, a.SubmittedAt, a.CreatedAt))
		tb := parseTime(firstNonEmpty(b.SubmittedAt8601, b.CreatedAt8601, b.SubmittedAt, b.CreatedAt))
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

	opt := platform.ReportSyncOptionsFrom(ctx)
	myUserID := c.currentUserID()
	details := 0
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

	var listErr error
	for _, item := range ordered {
		id := strings.TrimSpace(firstNonEmpty(item.ReportID, item.ID))
		r := c.convertReport(item, txByReport[id], paymentsKnown)
		if r.SubmittedAt.IsZero() {
			listErr = errors.New("cyberbay: invalid submitted report")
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
				applyReportComments(&r, comments, myUserID, opt.IncludeComments)
				r.Detailed = true
			}

			var ui *uniqueIssueJSON
			if uid := strings.TrimSpace(item.UniqueIssueID); uid != "" {
				fetchedUI, uerr := c.fetchUniqueIssue(ctx, uid)
				if uerr != nil {
					_ = flush()
					return uerr
				}
				ui = fetchedUI
				if ui != nil {
					applyUniqueIssueMeta(&r, *ui)
				}
			}

			if opt.IncludeBody {
				body, poc, impact, synced := c.extractReportBody(ctx, id, item, ui)
				if synced {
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

	return errors.Join(listErr, flush())
}

func (c *Client) fetchPaymentTransactions(ctx context.Context) (map[string][]platform.ReportPayment, bool, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/rewardservice/payment/transactions", &raw); err != nil {
		if isOptionalEndpointError(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	txs := decodeTransactions(raw)
	byReport := make(map[string][]platform.ReportPayment, len(txs))
	for i, tx := range txs {
		amt := firstPositiveFlex(tx.Amount, tx.NetAmount, tx.BountyAmount)
		if amt <= 0 {
			continue
		}
		reportID := strings.TrimSpace(firstNonEmpty(tx.ReportID, tx.ReportIDAlt))
		if reportID == "" && tx.Report != nil {
			reportID = strings.TrimSpace(firstNonEmpty(tx.Report.ReportID, tx.Report.ID))
		}
		if reportID == "" {
			continue
		}
		ref := strings.TrimSpace(firstNonEmpty(tx.TransactionID, tx.ID))
		if ref == "" {
			ref = fmt.Sprintf("tx-%d", i+1)
		}
		cur := strings.ToUpper(strings.TrimSpace(tx.Currency))
		if cur == "" {
			cur = "USD"
		}
		awardedAt := parseTime(firstNonEmpty(tx.AwardedAt8601, tx.CreatedAt8601, tx.AwardedAt, tx.CreatedAt, tx.PaidAt8601, tx.PaidAt))
		var aw time.Time
		if awardedAt != nil {
			aw = *awardedAt
		}
		paidAt := parseTime(firstNonEmpty(tx.PaidAt8601, tx.PaidAt))
		byReport[reportID] = append(byReport[reportID], platform.ReportPayment{
			Ref:       ref,
			Kind:      mapPaymentKind(firstNonEmpty(tx.Kind, tx.Type)),
			Amount:    amt,
			Currency:  cur,
			AwardedAt: aw,
			PaidAt:    paidAt,
			Status:    strings.TrimSpace(tx.Status),
		})
	}
	return byReport, true, nil
}

func decodeTransactions(raw json.RawMessage) []paymentTransactionJSON {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var direct []paymentTransactionJSON
	if json.Unmarshal(trimmed, &direct) == nil {
		return direct
	}
	var wrapped struct {
		Hits         []paymentTransactionJSON `json:"hits"`
		Transactions []paymentTransactionJSON `json:"transactions"`
		Items        []paymentTransactionJSON `json:"items"`
		Data         []paymentTransactionJSON `json:"data"`
	}
	if json.Unmarshal(trimmed, &wrapped) == nil {
		switch {
		case len(wrapped.Hits) > 0:
			return wrapped.Hits
		case len(wrapped.Transactions) > 0:
			return wrapped.Transactions
		case len(wrapped.Items) > 0:
			return wrapped.Items
		case len(wrapped.Data) > 0:
			return wrapped.Data
		}
	}
	return nil
}

func (c *Client) convertReport(item reportItemJSON, txs []platform.ReportPayment, paymentsKnown bool) platform.Report {
	id := strings.TrimSpace(firstNonEmpty(item.ReportID, item.ID))
	bountyID := strings.TrimSpace(item.BountyID)

	corpName := strings.TrimSpace(item.CorporateName)
	if corpName == "" && item.Corporate != nil {
		corpName = strings.TrimSpace(item.Corporate.Name)
	}
	bountyDesc := strings.TrimSpace(firstNonEmpty(item.BountyName, item.ProgramName, item.BountyDescription))
	var progName string
	if corpName != "" && bountyDesc != "" && !strings.EqualFold(corpName, bountyDesc) {
		progName = corpName + " \u2014 " + bountyDesc
	} else {
		progName = firstNonEmpty(bountyDesc, corpName)
	}
	if progName == "" && bountyID != "" {
		if m, ok := c.getMeta(bountyID); ok {
			mc := strings.TrimSpace(m.Corporate.Name)
			md := strings.TrimSpace(m.Description)
			if mc != "" && md != "" && !strings.EqualFold(mc, md) {
				progName = mc + " \u2014 " + md
			} else {
				progName = firstNonEmpty(md, mc)
			}
		}
	}

	state, waitingOn := mapReportState(item.Status)
	decidedSev := mapReportSeverity(item.Severity)
	subSev := mapReportSeverity(firstNonEmpty(item.SubmittedSeverity, item.InitialSeverity, item.ReporterSeverity))
	sev := decidedSev
	if sev == "" && subSev != "" && isOpenOrValidReportState(state) {
		sev = subSev
	}
	submittedAt := parseTime(firstNonEmpty(item.SubmittedAt8601, item.CreatedAt8601, item.SubmittedAt, item.CreatedAt))
	updatedAt := parseTime(firstNonEmpty(item.UpdatedAt8601, item.UpdatedAt))
	triagedAt := parseTime(item.TriagedAt8601)
	closedAt := parseTime(firstNonEmpty(item.ClosedAt8601, item.ResolvedAt8601))
	if closedAt == nil && isTerminalReportState(state) && updatedAt != nil {
		closedAt = updatedAt
	}

	payments := slices.Clone(txs)
	if len(payments) == 0 {
		if snapAmt, snapCur := parseAmountSnapshotPayout(item.AmountSnapshot, item.BountyAmount, item.PaidBounty, item.Currency); snapAmt > 0 {
			var aw time.Time
			if updatedAt != nil {
				aw = *updatedAt
			} else if submittedAt != nil {
				aw = *submittedAt
			}
			payments = append(payments, platform.ReportPayment{
				Ref:       "report-" + id,
				Kind:      "bounty",
				Amount:    snapAmt,
				Currency:  snapCur,
				AwardedAt: aw,
			})
			paymentsKnown = true
		}
	}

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
	if item.CVSSScore != nil && item.CVSSScore.Float64() > 0 {
		v := item.CVSSScore.Float64()
		cvss = &v
	} else if item.CVSS != nil && item.CVSS.Float64() > 0 {
		v := item.CVSS.Float64()
		cvss = &v
	}

	rawMap := map[string]any{
		"reportId":          id,
		"bountyId":          bountyID,
		"status":            strings.TrimSpace(item.Status),
		"severity":          strings.TrimSpace(item.Severity),
		"submittedSeverity": strings.TrimSpace(firstNonEmpty(item.SubmittedSeverity, item.InitialSeverity, item.ReporterSeverity)),
		"submittedAt8601":   firstNonEmpty(item.SubmittedAt8601, item.CreatedAt8601, item.SubmittedAt, item.CreatedAt),
		"updatedAt8601":     firstNonEmpty(item.UpdatedAt8601, item.UpdatedAt),
		"uniqueIssueId":     strings.TrimSpace(item.UniqueIssueID),
	}
	if len(bytes.TrimSpace(item.AmountSnapshot)) > 0 {
		rawMap["amountSnapshot"] = json.RawMessage(item.AmountSnapshot)
	}
	if cvss != nil {
		rawMap["cvssScore"] = *cvss
	}
	rawBytes, _ := json.Marshal(rawMap)

	r := platform.Report{
		Key:               id,
		ProgramHandle:     bountyID,
		ProgramName:       progName,
		Title:             strings.TrimSpace(firstNonEmpty(item.Title, item.Name)),
		URL:               strings.TrimSuffix(c.web.String(), "/") + "/report/" + url.PathEscape(id),
		State:             state,
		RawState:          strings.TrimSpace(item.Status),
		Severity:          sev,
		SubmittedSeverity: subSev,
		SeverityChanged:   subSev != "" && decidedSev != "" && subSev != decidedSev,
		CVSS:              cvss,
		TriagedAt:         triagedAt,
		FirstBountyAt:     firstBountyAt,
		ClosedAt:          closedAt,
		LastActivityAt:    updatedAt,
		WaitingOn:         waitingOn,
		Comments:          item.CommentsCount.Int(),
		Unread:            item.Unread,
		PaymentsKnown:     paymentsKnown,
		Payments:          payments,
		Marker:            fmt.Sprintf("%s|%s|%.2f|%s|%s|%d", item.Status, sev, totalPaid, firstNonEmpty(item.UpdatedAt8601, item.UpdatedAt), strings.TrimSpace(item.UniqueIssueID), item.CommentsCount.Int()),
		Raw:               rawBytes,
	}
	if submittedAt != nil {
		r.SubmittedAt = *submittedAt
	}
	return r
}

func parseAmountSnapshotPayout(raw json.RawMessage, bountyAmt, paidAmt flexFloat, fallbackCur string) (float64, string) {
	cur := strings.ToUpper(strings.TrimSpace(fallbackCur))
	if cur == "" {
		cur = "USD"
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		var scalar flexFloat
		if json.Unmarshal(trimmed, &scalar) == nil && scalar.Float64() > 0 {
			return scalar.Float64(), cur
		}
		var snap amountSnapshotJSON
		if json.Unmarshal(trimmed, &snap) == nil {
			if c := strings.ToUpper(strings.TrimSpace(snap.Currency)); c != "" {
				cur = c
			}
			if v := firstPositiveFlex(snap.Amount, snap.PaidAmount, snap.Bounty, snap.Reward); v > 0 {
				return v, cur
			}
		}
	}
	if v := firstPositiveFlex(paidAmt, bountyAmt); v > 0 {
		return v, cur
	}
	return 0, ""
}

type commentActorJSON struct {
	UserID      string `json:"userid"`
	UserIDAlt   string `json:"userId"`
	ID          string `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	Type        string `json:"type"`
}

type reportCommentJSON struct {
	CommentID  string            `json:"commentId"`
	ID         json.RawMessage   `json:"id"`
	AuthorID   string            `json:"authorId"`
	UserID     string            `json:"userId"`
	AuthorName string            `json:"authorName"`
	AuthorRole string            `json:"authorRole"`
	Role       string            `json:"role"`
	UserRole   string            `json:"userRole"`
	AuthorType string            `json:"authorType"`
	Type       string            `json:"type"`
	Status     string            `json:"status"`
	Body       string            `json:"body"`
	Comment    string            `json:"comment"`
	Message    string            `json:"message"`
	Content    string            `json:"content"`
	Text       string            `json:"text"`
	Internal   bool              `json:"internal"`
	IsInternal bool              `json:"isInternal"`
	Private    bool              `json:"private"`
	Visibility string            `json:"visibility"`
	CreatedAt  string            `json:"createdAt8601"`
	CreatedAlt string            `json:"createdAt"`
	UpdatedAt  string            `json:"updatedAt8601"`
	Author     *commentActorJSON `json:"author"`
	User       *commentActorJSON `json:"user"`
}

func (c *Client) fetchReportComments(ctx context.Context, reportID string) ([]reportCommentJSON, bool, error) {
	path := "/bountyservice/reports/" + url.PathEscape(reportID) + "/comments"
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return nil, false, err
		}
		if isOptionalEndpointError(err) {
			return nil, true, nil
		}
		return nil, false, nil
	}
	items, ok := decodeCommentItems(raw)
	if !ok {
		return nil, false, nil
	}
	return items, true, nil
}

func decodeCommentItems(raw json.RawMessage) ([]reportCommentJSON, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	var direct []reportCommentJSON
	if json.Unmarshal(trimmed, &direct) == nil {
		return direct, true
	}
	var wrapped struct {
		Hits     []reportCommentJSON `json:"hits"`
		Comments []reportCommentJSON `json:"comments"`
		Items    []reportCommentJSON `json:"items"`
		Data     []reportCommentJSON `json:"data"`
	}
	if json.Unmarshal(trimmed, &wrapped) == nil {
		switch {
		case wrapped.Hits != nil:
			return wrapped.Hits, true
		case wrapped.Comments != nil:
			return wrapped.Comments, true
		case wrapped.Items != nil:
			return wrapped.Items, true
		case wrapped.Data != nil:
			return wrapped.Data, true
		default:
			return nil, true
		}
	}
	return nil, false
}

func applyReportComments(r *platform.Report, comments []reportCommentJSON, myUserID string, includeBodies bool) {
	if len(comments) == 0 {
		return
	}
	var events []platform.ReportEvent
	for _, cm := range comments {
		if isInternalComment(cm) {
			continue
		}
		at := parseTime(firstNonEmpty(cm.CreatedAt, cm.CreatedAlt, cm.UpdatedAt))
		if at == nil {
			continue
		}
		var actor commentActorJSON
		switch {
		case cm.Author != nil:
			actor = *cm.Author
		case cm.User != nil:
			actor = *cm.User
		}
		authorID := strings.TrimSpace(firstNonEmpty(cm.AuthorID, cm.UserID, actor.UserID, actor.UserIDAlt, actor.ID))
		author := firstNonEmpty(cm.AuthorName, actor.Username, actor.DisplayName, actor.Name)
		roleStr := strings.ToLower(firstNonEmpty(cm.AuthorRole, cm.UserRole, cm.Role, cm.AuthorType, actor.Role, actor.Type, cm.Type))
		kind, role := classifyCommentRole(authorID, myUserID, roleStr)

		body := ""
		if includeBodies {
			body = platform.TrimEventBody(firstNonEmpty(cm.Body, cm.Comment, cm.Message, cm.Content, cm.Text))
		}
		extID := firstNonEmpty(cm.CommentID, strings.Trim(strings.TrimSpace(string(cm.ID)), `"`))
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
			if r.FirstResponseAt == nil || at.Before(*r.FirstResponseAt) {
				t := at
				r.FirstResponseAt = &t
			}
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
	if !isTerminalReportState(r.State) && len(events) > 0 {
		last := events[len(events)-1]
		if last.Kind != platform.EventCommentYou {
			for _, cm := range comments {
				if isInternalComment(cm) {
					continue
				}
				up := strings.ToUpper(firstNonEmpty(cm.Status, cm.Type))
				if strings.Contains(up, "REQUEST") || strings.Contains(up, "NEED_MORE_INFO") {
					r.WaitingOn = "you"
					break
				}
			}
		}
	}
}

func isInternalComment(cm reportCommentJSON) bool {
	if cm.Internal || cm.IsInternal || cm.Private {
		return true
	}
	vis := strings.ToLower(strings.TrimSpace(cm.Visibility))
	if vis == "internal" || vis == "private" {
		return true
	}
	typ := strings.ToUpper(strings.TrimSpace(cm.Type))
	return strings.Contains(typ, "INTERNAL")
}

func classifyCommentRole(authorID, myUserID, roleStr string) (kind, role string) {
	if authorID != "" && myUserID != "" && authorID == myUserID {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "researcher") || strings.Contains(roleStr, "hunter") ||
		strings.Contains(roleStr, "reporter") || roleStr == "you" || roleStr == "author" {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "bot") || strings.Contains(roleStr, "system") {
		return platform.EventCommentProgram, platform.EventRoleBot
	}
	if strings.Contains(roleStr, "corporate") || strings.Contains(roleStr, "company") ||
		strings.Contains(roleStr, "program") || strings.Contains(roleStr, "org") {
		return platform.EventCommentProgram, platform.EventRoleProgram
	}
	if strings.Contains(roleStr, "cyberbay") || strings.Contains(roleStr, "triage") ||
		strings.Contains(roleStr, "staff") || strings.Contains(roleStr, "admin") ||
		strings.Contains(roleStr, "moderator") {
		return platform.EventCommentProgram, platform.EventRoleTriage
	}
	return platform.EventCommentProgram, platform.EventRoleProgram
}

type uniqueIssueJSON struct {
	UniqueIssueID    string `json:"uniqueIssueId"`
	ID               string `json:"id"`
	Title            string `json:"title"`
	Status           string `json:"status"`
	Severity         string `json:"severity"`
	SubmittedAt8601  string `json:"submittedAt8601"`
	OriginalReportID string `json:"originalReportId"`
	DuplicateOf      string `json:"duplicateOf"`
	Description      string `json:"description"`
	Body             string `json:"body"`
	Details          string `json:"details"`
	Vulnerability    string `json:"vulnerabilityDetails"`
	PoC              string `json:"poc"`
	ProofOfConcept   string `json:"proofOfConcept"`
	StepsToReproduce string `json:"stepsToReproduce"`
	Reproduction     string `json:"reproduction"`
	Impact           string `json:"impact"`
}

func (c *Client) fetchUniqueIssue(ctx context.Context, uniqueIssueID string) (*uniqueIssueJSON, error) {
	path := "/bountyservice/uniqueissues/" + url.PathEscape(uniqueIssueID)
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return nil, err
		}
		if isOptionalEndpointError(err) {
			return nil, nil
		}
		return nil, nil
	}
	var ui uniqueIssueJSON
	if !decodeObjectOrData(raw, &ui) {
		return nil, nil
	}
	return &ui, nil
}

func applyUniqueIssueMeta(r *platform.Report, ui uniqueIssueJSON) {
	if r.State != platform.ReportDuplicate {
		return
	}
	if dup := firstNonEmpty(ui.OriginalReportID, ui.DuplicateOf); dup != "" && dup != r.Key {
		r.DuplicateOf = dup
	}
	sev := mapReportSeverity(ui.Severity)
	st, _ := mapReportState(ui.Status)
	subAt := parseTime(ui.SubmittedAt8601)
	if sev != "" || ui.Title != "" || ui.Status != "" || subAt != nil {
		r.Original = &platform.ReportOriginal{
			Severity:    sev,
			SubmittedAt: subAt,
			State:       st,
			Title:       strings.TrimSpace(ui.Title),
		}
		if sev != "" {
			r.Original.SeverityFrom = platform.OriginalFromPlatform
		}
	}
}

func (c *Client) extractReportBody(ctx context.Context, reportID string, item reportItemJSON, ui *uniqueIssueJSON) (body, poc, impact string, ok bool) {
	if ui != nil {
		body = firstNonEmpty(ui.Body, ui.Description, ui.Details, ui.Vulnerability)
		poc = firstNonEmpty(ui.PoC, ui.ProofOfConcept, ui.StepsToReproduce, ui.Reproduction)
		impact = strings.TrimSpace(ui.Impact)
		if body != "" || poc != "" || impact != "" {
			return body, poc, impact, true
		}
	}
	body = firstNonEmpty(item.Body, item.Description)
	poc = firstNonEmpty(item.PoC, item.ProofOfConcept, item.StepsToReproduce)
	impact = strings.TrimSpace(item.Impact)
	if body != "" || poc != "" || impact != "" {
		return body, poc, impact, true
	}
	// Best-effort detail lookup if IncludeBody is enabled and neither uniqueIssue nor item carried write-up text.
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/bountyservice/reports/"+url.PathEscape(reportID), &raw); err == nil {
		var detail reportItemJSON
		if decodeObjectOrData(raw, &detail) {
			body = firstNonEmpty(detail.Body, detail.Description)
			poc = firstNonEmpty(detail.PoC, detail.ProofOfConcept, detail.StepsToReproduce)
			impact = strings.TrimSpace(detail.Impact)
			return body, poc, impact, true
		}
	}
	if ui != nil {
		return "", "", "", true
	}
	return "", "", "", false
}

func mapReportState(status string) (state, waitingOn string) {
	up := strings.ToUpper(strings.TrimSpace(status))
	switch up {
	case "REQUEST", "NEED_MORE_INFO", "NEEDS_MORE_INFO", "INFO_REQUIRED", "AWAITING_INFO", "WAITING_FOR_HUNTER", "WAITING_ON_RESEARCHER":
		return platform.ReportTriaged, "you"
	case "NEW", "OPEN", "SUBMITTED", "PENDING", "CREATED":
		return platform.ReportNew, "program"
	case "TRIAGE", "TRIAGING", "IN_REVIEW", "UNDER_REVIEW", "REVIEWING":
		return platform.ReportTriaged, "program"
	case "ACCEPTED", "VALID", "CONFIRMED", "APPROVED", "REWARDED":
		return platform.ReportAccepted, "program"
	case "RESOLVED", "FIXED", "CLOSED", "COMPLETED", "PAID":
		return platform.ReportResolved, ""
	case "ACCEPTED_RISK":
		return platform.ReportAcceptedRisk, ""
	case "DUPLICATE", "DUP":
		return platform.ReportDuplicate, ""
	case "INFORMATIVE", "INFO":
		return platform.ReportInformative, ""
	case "NOT_APPLICABLE", "NA", "N/A", "REJECTED", "INVALID":
		return platform.ReportNotApplicable, ""
	case "OUT_OF_SCOPE", "OOS":
		return platform.ReportOutOfScope, ""
	case "SPAM":
		return platform.ReportSpam, ""
	default:
		if strings.Contains(up, "REQUEST") || strings.Contains(up, "MORE_INFO") {
			return platform.ReportTriaged, "you"
		}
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
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "NONE", "INFO", "INFORMATIONAL":
		return platform.SeverityNone
	case "LOW":
		return platform.SeverityLow
	case "MEDIUM":
		return platform.SeverityMedium
	case "HIGH":
		return platform.SeverityHigh
	case "CRITICAL":
		return platform.SeverityCritical
	default:
		return ""
	}
}

func mapPaymentKind(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "bonus":
		return "bonus"
	case "retest":
		return "retest"
	case "bounty", "reward", "":
		return "bounty"
	default:
		return "other"
	}
}

func firstNonEmptyRawSlice(slicesList ...[]json.RawMessage) []json.RawMessage {
	for _, sl := range slicesList {
		if len(sl) > 0 {
			return sl
		}
	}
	return nil
}
