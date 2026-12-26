package inspectiv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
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
// Per-submission detail fetches allow-list ONLY thread/comment fields and NEVER
// read or store descriptions, PoCs, or write-ups.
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
// payout dates/statuses, and fetches allow-listed thread/comment fields from
// /submissions/{uuid}/ and /threads/{thread_uuid}/ for reports whose marker
// changed (up to maxDetails). It NEVER fetches or stores write-ups/PoCs/internal notes.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return false, fmt.Errorf("inspectiv: reports: %w", err)
	}

	txns, txnErr := c.fetchTransactions(ctx)
	if txnErr != nil && (errors.Is(txnErr, ErrSessionExpired) || ctx.Err() != nil) {
		return false, fmt.Errorf("inspectiv: transactions: %w", txnErr)
	}
	txnIndex := buildTxnIndex(txns)

	opt := platform.ReportSyncOptionsFrom(ctx)
	var pages platform.ReportPages
	var listErr error
	var all []platform.Report
	flushAll := func(fetchComments bool) error {
		titleCounts := map[string]int{}
		for _, r := range all {
			if tk := txnTitleKey(r.ProgramHandle, r.Title); tk != "" {
				titleCounts[tk]++
			}
		}
		slices.SortStableFunc(all, func(a, b platform.Report) int {
			return b.SubmittedAt.Compare(a.SubmittedAt)
		})
		details := 0
		c.stateMu.RLock()
		myUser := strings.TrimSpace(c.username)
		c.stateMu.RUnlock()
		for i := range all {
			if txnErr == nil {
				enrichSubmissionPayments(&all[i], txnIndex, titleCounts)
			} else {
				// Never replace previously observed payments with an incomplete feed.
				all[i].PaymentsKnown = false
				all[i].Payments = nil
			}
			if fetchComments && known[all[i].Key] != all[i].Marker && details < maxDetails {
				details++
				msgs, writeup, ok, cerr := c.fetchSubmissionComments(ctx, all[i].Key)
				if cerr != nil {
					return cerr
				}
				if ok {
					applyThreadMessages(&all[i], msgs, myUser, opt.IncludeComments)
					if opt.IncludeBody {
						all[i].Body = platform.TrimReportBody(writeup.body)
						all[i].PoC = platform.TrimReportBody(writeup.poc)
						all[i].Impact = platform.TrimReportBody(writeup.impact)
						all[i].BodySynced = true
					}
					all[i].Detailed = true
				}
			}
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
			_ = flushAll(false)
			return false, fmt.Errorf("inspectiv: reports exceeded %d pages", maxPages)
		}
		var page submissionsPageJSON
		u := fmt.Sprintf("/submissions/list/?page=%d", pageNo)
		if err := c.getJSON(ctx, u, &page); err != nil {
			_ = flushAll(false)
			return false, fmt.Errorf("inspectiv: reports page %d: %w", pageNo, err)
		}

		more, err := platform.CheckReportPage(&pages, page.Results, func(r submissionItemJSON) string { return r.UUID }, platform.ReportPageInfo{Total: page.Count, Pages: page.TotalPages, Next: page.Next != nil && *page.Next != ""})
		if err != nil {
			return false, errors.Join(fmt.Errorf("inspectiv: reports page %d: %w", pageNo, err), flushAll(false))
		}
		for _, item := range page.Results {
			r := c.convertSubmission(item)
			if r.Key == "" || r.SubmittedAt.IsZero() {
				listErr = errors.New("inspectiv: invalid submitted report")
				continue
			}
			all = append(all, r)
		}

		if !more {
			break
		}
	}

	if err := flushAll(true); err != nil {
		return false, err
	}
	return listErr == nil, errors.Join(listErr, txnErr)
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
	var txnErr error
	seen := map[string]bool{}
	for _, tmpl := range paths {
		items, err := c.fetchTransactionEndpoint(ctx, tmpl)
		if err != nil {
			if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
				return nil, err
			}
			txnErr = errors.Join(txnErr, fmt.Errorf("inspectiv: incomplete transactions: %w", err))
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
	return out, txnErr
}

func (c *Client) fetchTransactionEndpoint(ctx context.Context, tmpl string) ([]transactionItemJSON, error) {
	var out []transactionItemJSON
	var pages platform.ReportPages
	for pageNo := 1; pageNo <= maxPages; pageNo++ {
		var page transactionsPageJSON
		if err := c.getJSON(ctx, fmt.Sprintf(tmpl, pageNo), &page); err != nil {
			var ae *apiError
			if pageNo == 1 && errors.As(err, &ae) && (ae.StatusCode == http.StatusNotFound || ae.StatusCode == http.StatusForbidden) {
				return nil, nil
			}
			return nil, err
		}
		more, err := platform.CheckReportPage(&pages, page.Results, nil, platform.ReportPageInfo{Pages: page.TotalPages, Next: page.Next != nil && *page.Next != ""})
		if err != nil {
			return nil, err
		}
		out = append(out, page.Results...)
		if !more {
			return out, nil
		}
	}
	return nil, fmt.Errorf("inspectiv: transactions exceeded %d pages", maxPages)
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
		Detailed:      false,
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

// submissionDetailJSON extracts thread references, comments/messages, and
// optional report write-up fields (description/PoC/impact) returned by /submissions/{uuid}/.
type submissionDetailJSON struct {
	Thread           json.RawMessage `json:"thread"`
	ThreadUUID       string          `json:"thread_uuid"`
	Comments         []threadMsgJSON `json:"comments"`
	Messages         []threadMsgJSON `json:"messages"`
	Description      string          `json:"description"`
	Body             string          `json:"body"`
	PoC              string          `json:"poc"`
	ProofOfConcept   string          `json:"proof_of_concept"`
	StepsToReproduce string          `json:"steps_to_reproduce"`
	Impact           string          `json:"impact"`
}

type submissionWriteup struct {
	body, poc, impact string
}

type threadActorJSON struct {
	UUID         string `json:"uuid"`
	Username     string `json:"username"`
	Handle       string `json:"handle"`
	DisplayName  string `json:"display_name"`
	FullName     string `json:"full_name"`
	Name         string `json:"name"`
	Role         string `json:"role"`
	RoleDisplay  string `json:"role_display"`
	UserType     string `json:"user_type"`
	Type         string `json:"type"`
	IsResearcher *bool  `json:"is_researcher"`
	IsStaff      *bool  `json:"is_staff"`
	IsTriage     *bool  `json:"is_triage"`
}

type threadMsgJSON struct {
	UUID        string           `json:"uuid"`
	ID          json.RawMessage  `json:"id"`
	Message     string           `json:"message"`
	Body        string           `json:"body"`
	Comment     string           `json:"comment"`
	Content     string           `json:"content"`
	Text        string           `json:"text"`
	Internal    bool             `json:"internal"`
	IsInternal  bool             `json:"is_internal"`
	IsPrivate   bool             `json:"is_private"`
	Private     bool             `json:"private"`
	DateCreated string           `json:"date_created"`
	CreatedAt   string           `json:"created_at"`
	Timestamp   string           `json:"timestamp"`
	AuthorRole  string           `json:"author_role"`
	Role        string           `json:"role"`
	UserType    string           `json:"user_type"`
	Type        string           `json:"type"`
	Author      *threadActorJSON `json:"author"`
	User        *threadActorJSON `json:"user"`
	Sender      *threadActorJSON `json:"sender"`
	CreatedBy   *threadActorJSON `json:"created_by"`
}

func (c *Client) fetchSubmissionComments(ctx context.Context, subUUID string) ([]threadMsgJSON, submissionWriteup, bool, error) {
	var detail submissionDetailJSON
	path := fmt.Sprintf("/submissions/%s/", url.PathEscape(subUUID))
	if err := c.getJSON(ctx, path, &detail); err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return nil, submissionWriteup{}, false, err
		}
		if isUnavailableStatus(err) {
			return nil, submissionWriteup{}, true, nil
		}
		c.log.Debug("inspectiv: submission detail unavailable", "submission", subUUID, "err", err)
		return nil, submissionWriteup{}, false, nil
	}
	writeup := submissionWriteup{
		body:   firstNonEmpty(detail.Description, detail.Body),
		poc:    firstNonEmpty(detail.PoC, detail.ProofOfConcept, detail.StepsToReproduce),
		impact: detail.Impact,
	}

	var msgs []threadMsgJSON
	msgs = append(msgs, detail.Comments...)
	msgs = append(msgs, detail.Messages...)

	threadUUID, embedded := parseThreadRef(detail.Thread)
	if threadUUID == "" {
		threadUUID = strings.TrimSpace(detail.ThreadUUID)
	} else if strings.TrimSpace(detail.ThreadUUID) != "" {
		threadUUID = strings.TrimSpace(detail.ThreadUUID)
	}
	msgs = append(msgs, embedded...)

	if threadUUID != "" {
		var raw json.RawMessage
		tpath := fmt.Sprintf("/threads/%s/", url.PathEscape(threadUUID))
		if err := c.getJSON(ctx, tpath, &raw); err != nil {
			if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
				return nil, submissionWriteup{}, false, err
			}
			if isUnavailableStatus(err) {
				return dedupThreadMessages(msgs), writeup, true, nil
			}
			c.log.Debug("inspectiv: thread fetch unavailable", "thread", threadUUID, "err", err)
			return nil, submissionWriteup{}, false, nil
		}
		tmsgs, ok := decodeThreadMessages(raw)
		if !ok {
			c.log.Debug("inspectiv: unexpected thread payload", "thread", threadUUID)
			return nil, submissionWriteup{}, false, nil
		}
		msgs = append(msgs, tmsgs...)
	}

	return dedupThreadMessages(msgs), writeup, true, nil
}

func isUnavailableStatus(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && (ae.StatusCode == http.StatusNotFound || ae.StatusCode == http.StatusForbidden || ae.StatusCode == http.StatusMethodNotAllowed)
}

func parseThreadRef(raw json.RawMessage) (string, []threadMsgJSON) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s), nil
	}
	var obj struct {
		UUID     string          `json:"uuid"`
		ID       string          `json:"id"`
		Messages []threadMsgJSON `json:"messages"`
		Comments []threadMsgJSON `json:"comments"`
		Results  []threadMsgJSON `json:"results"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		var embedded []threadMsgJSON
		embedded = append(embedded, obj.Messages...)
		embedded = append(embedded, obj.Comments...)
		embedded = append(embedded, obj.Results...)
		return firstNonEmpty(strings.TrimSpace(obj.UUID), strings.TrimSpace(obj.ID)), embedded
	}
	return "", nil
}

func decodeThreadMessages(raw json.RawMessage) ([]threadMsgJSON, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, true
	}
	var direct []threadMsgJSON
	if json.Unmarshal(raw, &direct) == nil {
		return direct, true
	}
	var wrapped struct {
		Results  []threadMsgJSON `json:"results"`
		Messages []threadMsgJSON `json:"messages"`
		Comments []threadMsgJSON `json:"comments"`
		Posts    []threadMsgJSON `json:"posts"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		var out []threadMsgJSON
		out = append(out, wrapped.Results...)
		out = append(out, wrapped.Messages...)
		out = append(out, wrapped.Comments...)
		out = append(out, wrapped.Posts...)
		return out, true
	}
	return nil, false
}

func dedupThreadMessages(msgs []threadMsgJSON) []threadMsgJSON {
	if len(msgs) <= 1 {
		return msgs
	}
	seen := map[string]bool{}
	out := make([]threadMsgJSON, 0, len(msgs))
	for _, m := range msgs {
		extID := threadMsgExtID(m)
		if extID != "" {
			if seen[extID] {
				continue
			}
			seen[extID] = true
		}
		out = append(out, m)
	}
	return out
}

func threadMsgExtID(m threadMsgJSON) string {
	if u := strings.TrimSpace(m.UUID); u != "" {
		return u
	}
	s := strings.Trim(strings.TrimSpace(string(m.ID)), `"`)
	if s == "null" {
		return ""
	}
	return s
}

func applyThreadMessages(r *platform.Report, msgs []threadMsgJSON, myUser string, includeBodies bool) {
	if len(msgs) == 0 {
		return
	}
	var events []platform.ReportEvent
	for _, m := range msgs {
		if m.Internal || m.IsInternal || m.IsPrivate || m.Private ||
			strings.Contains(strings.ToLower(m.Type), "internal") {
			continue
		}
		at := parseTime(firstNonEmpty(m.DateCreated, m.CreatedAt, m.Timestamp))
		if at == nil {
			continue
		}
		actor := threadActorJSON{}
		switch {
		case m.Author != nil:
			actor = *m.Author
		case m.User != nil:
			actor = *m.User
		case m.Sender != nil:
			actor = *m.Sender
		case m.CreatedBy != nil:
			actor = *m.CreatedBy
		}
		author := firstNonEmpty(
			strings.TrimSpace(actor.Username),
			strings.TrimSpace(actor.Handle),
			strings.TrimSpace(actor.DisplayName),
			strings.TrimSpace(actor.Name),
			strings.TrimSpace(actor.FullName),
		)
		roleStr := strings.ToLower(firstNonEmpty(
			m.AuthorRole, m.Role, m.UserType,
			actor.Role, actor.RoleDisplay, actor.UserType, actor.Type, m.Type,
		))
		kind, role := classifyThreadActor(actor, author, myUser, roleStr)
		body := ""
		if includeBodies {
			body = platform.TrimEventBody(firstNonEmpty(m.Message, m.Body, m.Comment, m.Content, m.Text))
		}
		events = append(events, platform.ReportEvent{
			At:         *at,
			Kind:       kind,
			Author:     author,
			AuthorRole: role,
			Body:       body,
			ExternalID: threadMsgExtID(m),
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

func classifyThreadActor(actor threadActorJSON, author, myUser, roleStr string) (kind, role string) {
	if (actor.IsResearcher != nil && *actor.IsResearcher) ||
		(myUser != "" && author != "" && strings.EqualFold(author, myUser)) ||
		strings.Contains(roleStr, "researcher") || strings.Contains(roleStr, "hunter") ||
		strings.Contains(roleStr, "reporter") || roleStr == "you" {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "bot") || strings.Contains(roleStr, "system") {
		return platform.EventCommentProgram, platform.EventRoleBot
	}
	if (actor.IsTriage != nil && *actor.IsTriage) || strings.Contains(roleStr, "triage") {
		return platform.EventCommentProgram, platform.EventRoleTriage
	}
	if (actor.IsStaff != nil && *actor.IsStaff) ||
		strings.Contains(roleStr, "staff") || strings.Contains(roleStr, "admin") ||
		strings.Contains(roleStr, "moderator") || strings.Contains(roleStr, "inspectiv") {
		return platform.EventCommentProgram, platform.EventRoleStaff
	}
	return platform.EventCommentProgram, platform.EventRoleProgram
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
