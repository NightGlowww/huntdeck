package inspectiv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type submissionsPageJSON struct {
	Next       *string              `json:"next"`
	Previous   *string              `json:"previous"`
	Count      int                  `json:"count"`
	TotalPages int                  `json:"total_pages"`
	Results    []submissionItemJSON `json:"results"`
}

type submissionProgramJSON struct {
	UUID  string `json:"uuid"`
	Title string `json:"title"`
}

type submissionVulnTypeJSON struct {
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

type transactionItemJSON struct {
	UUID           string                 `json:"uuid"`
	SubmissionUUID string                 `json:"submission_uuid"`
	Submission     *submissionProgramJSON `json:"submission"`
	Program        *submissionProgramJSON `json:"program"`
	Title          string                 `json:"title"`
	Amount         float64                `json:"amount"`
	Payout         float64                `json:"payout"`
	Status         string                 `json:"status"`
	StatusDisplay  string                 `json:"status_display"`
	DateCreated    string                 `json:"date_created"`
	DatePaid       string                 `json:"date_paid"`
	PaidAt         string                 `json:"paid_at"`
	UpdatedAt      string                 `json:"updated_at"`
}

type transactionsPageJSON struct {
	Next       *string               `json:"next"`
	TotalPages int                   `json:"total_pages"`
	Results    []transactionItemJSON `json:"results"`
}

// submissionItemJSON captures metadata-only fields from /submissions/list/.
// HuntDeck NEVER calls /submissions/{uuid}/ or /threads/{uuid}/.
type submissionItemJSON struct {
	UUID              string                   `json:"uuid"`
	Title             string                   `json:"title"`
	Priority          int                      `json:"priority"`
	PriorityDisplay   string                   `json:"priority_display"`
	Status            int                      `json:"status"`
	StatusDisplay     string                   `json:"status_display"`
	Resolution        int                      `json:"resolution"`
	ResolutionDisplay string                   `json:"resolution_display"`
	Payout            float64                  `json:"payout"`
	PayoutDisplay     string                   `json:"payout_display"`
	BountyStatus      string                   `json:"bounty_status"`
	DateCreated       string                   `json:"date_created"`
	Program           submissionProgramJSON    `json:"program"`
	VulnerabilityType []submissionVulnTypeJSON `json:"vulnerability_types"`
}

// ReportsConfigured implements platform.ReportFetcher.
func (c *Client) ReportsConfigured() bool { return c.authenticated() }

// FetchReports implements platform.ReportFetcher.
// It paginates GET /submissions/list/?page=1..N (omitting start_date and
// end_date) plus /transactions/list/ and /transactions/researcher-pending/ for
// payout dates/statuses, and NEVER fetches /submissions/{uuid}/ or /threads/{uuid}/.
func (c *Client) FetchReports(ctx context.Context, _ map[string]string, _ int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return false, fmt.Errorf("inspectiv: reports: %w", err)
	}

	txns, err := c.fetchTransactions(ctx)
	if err != nil {
		return false, fmt.Errorf("inspectiv: transactions: %w", err)
	}
	txnIndex := buildTxnIndex(txns)

	seen := map[string]bool{}
	var all []platform.Report
	flushAll := func() error {
		titleCounts := map[string]int{}
		for _, r := range all {
			if tk := txnTitleKey(r.ProgramHandle, r.Title); tk != "" {
				titleCounts[tk]++
			}
		}
		for i := range all {
			enrichSubmissionPayments(&all[i], txnIndex, titleCounts)
		}
		for i := 0; i < len(all); i += 25 {
			end := min(i+25, len(all))
			if err := save(ctx, all[i:end]); err != nil {
				return err
			}
		}
		return nil
	}

	for pageNo := 1; ; pageNo++ {
		if pageNo > maxPages {
			_ = flushAll()
			return false, fmt.Errorf("inspectiv: reports exceeded %d pages", maxPages)
		}
		var page submissionsPageJSON
		u := fmt.Sprintf("/submissions/list/?page=%d", pageNo)
		if err := c.getJSON(ctx, u, &page); err != nil {
			_ = flushAll()
			return false, fmt.Errorf("inspectiv: reports page %d: %w", pageNo, err)
		}

		for _, item := range page.Results {
			uuid := strings.TrimSpace(item.UUID)
			if uuid == "" || seen[uuid] {
				continue
			}
			seen[uuid] = true
			r := c.convertSubmission(item)
			if r.Key == "" || r.SubmittedAt.IsZero() {
				continue
			}
			all = append(all, r)
		}

		if len(page.Results) == 0 {
			break
		}
		if page.TotalPages > 0 && pageNo >= page.TotalPages && page.Next == nil {
			break
		}
		if page.TotalPages == 0 && page.Next == nil {
			break
		}
	}

	if err := flushAll(); err != nil {
		return false, err
	}
	return true, nil
}

type txnIndex struct {
	bySubUUID map[string][]transactionItemJSON
	byTitle   map[string][]transactionItemJSON
}

func (c *Client) fetchTransactions(ctx context.Context) ([]transactionItemJSON, error) {
	paths := []string{
		"/transactions/list/?page=%d&sort_direction=desc&sort_field=title&filter_type=all&title=",
		"/transactions/researcher-pending/?page=%d&sort_direction=desc&sort_field=title&title=",
	}
	var out []transactionItemJSON
	seen := map[string]bool{}
	for _, tmpl := range paths {
		items, err := c.fetchTransactionEndpoint(ctx, tmpl)
		if err != nil {
			if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
				return nil, err
			}
			c.log.Debug("inspectiv: transactions fetch skipped", "path", tmpl, "err", err)
			continue
		}
		for _, it := range items {
			key := strings.TrimSpace(it.UUID)
			if key == "" {
				key = fmt.Sprintf("%s|%s|%s|%.2f|%s", txnSubmissionUUID(it), txnTitleKey(txnProgramUUID(it), it.Title), strings.TrimSpace(it.DateCreated), firstPositive(it.Amount, it.Payout), strings.TrimSpace(it.Status))
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, it)
		}
	}
	return out, nil
}

func (c *Client) fetchTransactionEndpoint(ctx context.Context, tmpl string) ([]transactionItemJSON, error) {
	var out []transactionItemJSON
	for pageNo := 1; pageNo <= maxPages; pageNo++ {
		var page transactionsPageJSON
		if err := c.getJSON(ctx, fmt.Sprintf(tmpl, pageNo), &page); err != nil {
			var ae *apiError
			if pageNo == 1 && errors.As(err, &ae) && (ae.StatusCode == http.StatusNotFound || ae.StatusCode == http.StatusForbidden) {
				return nil, nil
			}
			return nil, err
		}
		out = append(out, page.Results...)
		if len(page.Results) == 0 || page.Next == nil || (page.TotalPages > 0 && pageNo >= page.TotalPages) {
			break
		}
	}
	return out, nil
}

func buildTxnIndex(txns []transactionItemJSON) txnIndex {
	idx := txnIndex{
		bySubUUID: map[string][]transactionItemJSON{},
		byTitle:   map[string][]transactionItemJSON{},
	}
	for _, t := range txns {
		if sid := txnSubmissionUUID(t); sid != "" {
			idx.bySubUUID[sid] = append(idx.bySubUUID[sid], t)
			continue
		}
		if tk := txnTitleKey(txnProgramUUID(t), t.Title); tk != "" {
			idx.byTitle[tk] = append(idx.byTitle[tk], t)
		}
	}
	return idx
}

func enrichSubmissionPayments(r *platform.Report, idx txnIndex, titleCounts map[string]int) {
	txns := idx.bySubUUID[r.Key]
	if len(txns) == 0 {
		if tk := txnTitleKey(r.ProgramHandle, r.Title); tk != "" && titleCounts[tk] == 1 {
			if cand := idx.byTitle[tk]; len(cand) == 1 {
				txns = cand
			}
		}
	}
	if len(txns) == 0 {
		return
	}

	if len(r.Payments) == 1 && len(txns) == 1 {
		tx := txns[0]
		if ref := strings.TrimSpace(tx.UUID); ref != "" {
			r.Payments[0].Ref = ref
		}
		if st := firstNonEmpty(strings.TrimSpace(tx.StatusDisplay), strings.TrimSpace(tx.Status)); st != "" {
			r.Payments[0].Status = st
		}
		if created := parseTime(tx.DateCreated); created != nil {
			r.Payments[0].AwardedAt = *created
		}
		if paid := transactionPaidAt(tx); paid != nil {
			r.Payments[0].PaidAt = paid
		}
		return
	}

	if len(r.Payments) == 0 {
		for i, tx := range txns {
			amt := firstPositive(tx.Amount, tx.Payout)
			if amt <= 0 {
				continue
			}
			awarded := r.SubmittedAt
			if created := parseTime(tx.DateCreated); created != nil {
				awarded = *created
			}
			r.Payments = append(r.Payments, platform.ReportPayment{
				Ref:       firstNonEmpty(strings.TrimSpace(tx.UUID), fmt.Sprintf("%s-txn-%d", r.Key, i+1)),
				Kind:      "bounty",
				Amount:    amt,
				Currency:  currencyUSD,
				AwardedAt: awarded,
				PaidAt:    transactionPaidAt(tx),
				Status:    firstNonEmpty(strings.TrimSpace(tx.StatusDisplay), strings.TrimSpace(tx.Status)),
			})
		}
	}
}

func txnSubmissionUUID(t transactionItemJSON) string {
	if t.Submission != nil && strings.TrimSpace(t.Submission.UUID) != "" {
		return strings.TrimSpace(t.Submission.UUID)
	}
	return strings.TrimSpace(t.SubmissionUUID)
}

func txnProgramUUID(t transactionItemJSON) string {
	if t.Program != nil {
		return strings.TrimSpace(t.Program.UUID)
	}
	return ""
}

func txnTitleKey(programUUID, title string) string {
	p := strings.TrimSpace(programUUID)
	t := strings.ToLower(strings.TrimSpace(title))
	if p == "" || t == "" {
		return ""
	}
	return p + "\x00" + t
}

func transactionPaidAt(t transactionItemJSON) *time.Time {
	if p := parseTime(t.DatePaid); p != nil {
		return p
	}
	if p := parseTime(t.PaidAt); p != nil {
		return p
	}
	st := strings.ToLower(firstNonEmpty(strings.TrimSpace(t.StatusDisplay), strings.TrimSpace(t.Status)))
	if strings.Contains(st, "paid") || strings.Contains(st, "complete") || strings.Contains(st, "settled") {
		return parseTime(t.UpdatedAt)
	}
	return nil
}

func firstPositive(vals ...float64) float64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (c *Client) convertSubmission(item submissionItemJSON) platform.Report {
	key := strings.TrimSpace(item.UUID)
	state, waitingOn := mapSubmissionState(item.Status, item.Resolution)
	sev, sevLabel := mapPriority(item.Priority, item.PriorityDisplay)

	rawState := buildRawState(item.Status, item.StatusDisplay, item.Resolution, item.ResolutionDisplay)
	submitted := parseTime(item.DateCreated)

	var payments []platform.ReportPayment
	if item.Payout > 0 {
		p := platform.ReportPayment{
			Ref:      key + "-bounty",
			Kind:     "bounty",
			Amount:   item.Payout,
			Currency: currencyUSD,
			Status:   strings.TrimSpace(item.BountyStatus),
		}
		if submitted != nil {
			p.AwardedAt = *submitted
		}
		payments = append(payments, p)
	}

	r := platform.Report{
		Key:           key,
		ProgramHandle: strings.TrimSpace(item.Program.UUID),
		ProgramName:   strings.TrimSpace(item.Program.Title),
		Title:         strings.TrimSpace(item.Title),
		URL:           strings.TrimSuffix(c.web.String(), "/") + "/#/submissions/" + url.PathEscape(key),
		State:         state,
		RawState:      rawState,
		Severity:      sev,
		SeverityLabel: sevLabel,
		WaitingOn:     waitingOn,
		Detailed:      true,
		PaymentsKnown: true,
		Payments:      payments,
		Marker:        fmt.Sprintf("%d|%d|%d|%.2f|%s", item.Status, item.Resolution, item.Priority, item.Payout, strings.TrimSpace(item.BountyStatus)),
	}
	if submitted != nil {
		r.SubmittedAt = *submitted
	}

	r.Raw, _ = json.Marshal(map[string]any{
		"uuid":               key,
		"priority":           item.Priority,
		"priority_display":   item.PriorityDisplay,
		"status":             item.Status,
		"status_display":     item.StatusDisplay,
		"resolution":         item.Resolution,
		"resolution_display": item.ResolutionDisplay,
		"payout":             item.Payout,
		"bounty_status":      item.BountyStatus,
		"program_uuid":       item.Program.UUID,
	})
	return r
}

func mapSubmissionState(status, resolution int) (state, waitingOn string) {
	switch resolution {
	case 2: // Accepted
		if status == 3 {
			return platform.ReportResolved, ""
		}
		return platform.ReportAccepted, "program"
	case 4: // Duplicate
		return platform.ReportDuplicate, ""
	case 3: // Rejected
		return platform.ReportNotApplicable, ""
	}

	switch status {
	case 1: // New
		return platform.ReportNew, "program"
	case 2, 4: // In review, Validating
		return platform.ReportTriaged, "program"
	case 3: // Closed without Accepted/Rejected/Duplicate
		return platform.ReportInformative, ""
	default:
		return platform.ReportNew, ""
	}
}

func buildRawState(status int, statusDisplay string, resolution int, resolutionDisplay string) string {
	sd := strings.TrimSpace(statusDisplay)
	if sd == "" {
		switch status {
		case 1:
			sd = "New"
		case 2:
			sd = "In review"
		case 3:
			sd = "Closed"
		case 4:
			sd = "Validating"
		}
	}
	rd := strings.TrimSpace(resolutionDisplay)
	if rd == "" {
		switch resolution {
		case 1:
			rd = "Unresolved"
		case 2:
			rd = "Accepted"
		case 3:
			rd = "Rejected"
		case 4:
			rd = "Duplicate"
		}
	}
	if rd != "" && !strings.EqualFold(rd, "Unresolved") {
		if sd != "" && !strings.EqualFold(sd, rd) {
			return sd + " (" + rd + ")"
		}
		return rd
	}
	return sd
}

func mapPriority(priority int, display string) (sev, label string) {
	label = strings.TrimSpace(display)
	switch priority {
	case 0:
		sev = platform.SeverityCritical
		if label == "" {
			label = "Critical"
		}
	case 1:
		sev = platform.SeverityHigh
		if label == "" {
			label = "High"
		}
	case 2:
		sev = platform.SeverityMedium
		if label == "" {
			label = "Medium"
		}
	case 3:
		sev = platform.SeverityLow
		if label == "" {
			label = "Low"
		}
	case 4:
		sev = platform.SeverityNone
		if label == "" {
			label = "Informational"
		}
	case 5:
		sev = platform.SeverityNone
		if label == "" {
			label = "None"
		}
	}
	return sev, label
}
