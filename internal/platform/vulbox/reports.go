package vulbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// VulBox partitions submitted reports across 5 project-category tabs:
//
//	0  = 常规漏洞 (Normal / Public SRC)
//	9  = 企业SRC漏洞 (Enterprise SRC)
//	3  = 私密项目漏洞 (Private)
//	5  = 闪测漏洞 (Flash Test)
//	11 = 攻防/专属漏洞 (Private Attack/Defense)
var reportTabs = []int{0, 9, 3, 5, 11}

type pagedReports struct {
	CurrentPage int              `json:"current_page"`
	LastPage    int              `json:"last_page"`
	PerPage     int              `json:"per_page"`
	Total       int              `json:"total"`
	Data        []reportItemJSON `json:"data"`
}

// reportItemJSON captures metadata-only fields from /hacker/vulnerability/list.
// HuntDeck NEVER fetches write-up bodies (/hacker/bugs/detail/base).
type reportItemJSON struct {
	ID                flexInt64  `json:"id"`
	BugLongID         string     `json:"bug_long_id"`
	BugTitle          string     `json:"bug_title"`
	BugTitleLong      string     `json:"bug_title_long"`
	BugTID            flexInt64  `json:"bug_tid"`
	ProjectID         flexInt64  `json:"project_id"`
	TaskTitle         string     `json:"task_title"`
	ProjectName       string     `json:"project_name"`
	BugFirmName       string     `json:"bug_firm_name"`
	BugType           int        `json:"bug_type"`
	BugLevel          int        `json:"bug_level"`
	BugFinalLevel     int        `json:"bug_final_level"`
	BugLevelR         int        `json:"bug_level_r"`
	BugLevelY         int        `json:"bug_level_y"`
	BugFinalLevelName string     `json:"bug_final_level_name"`
	BugStatus         *int       `json:"bug_status"`
	Status            *int       `json:"status"`
	BugStatusDesc     string     `json:"bug_status_desc"`
	BugValid          int        `json:"bug_valid"`
	Valid             string     `json:"valid"`
	BugQuality        int        `json:"bug_quality"`
	BugMoney          flexFloat  `json:"bug_money"`
	BugAward          flexFloat  `json:"bug_award"`
	BugActivityMoney  flexFloat  `json:"bug_activity_money"`
	BugTotalScore     flexInt64  `json:"bug_total_score"`
	BugUpdata         flexString `json:"bug_updata"`
	CreatedAt         flexString `json:"created_at"`
	UpdateAt          flexString `json:"update_at"`
	BugAuditTime      flexInt64  `json:"bug_audit_time"`
	BugApproveTime    flexInt64  `json:"bug_approve_time"`
}

func (r reportItemJSON) effectiveStatus() int {
	if r.BugStatus != nil {
		return *r.BugStatus
	}
	if r.Status != nil {
		return *r.Status
	}
	return 0
}

func (r reportItemJSON) effectiveTID() int64 {
	if r.BugTID.Int64() > 0 {
		return r.BugTID.Int64()
	}
	return r.ProjectID.Int64()
}

type submittedProjectsPage struct {
	CurrentPage int `json:"current_page"`
	LastPage    int `json:"last_page"`
	Data        []struct {
		ID        flexInt64 `json:"id"`
		TaskID    flexInt64 `json:"task_id"`
		BugTID    flexInt64 `json:"bug_tid"`
		TaskTitle string    `json:"task_title"`
		Title     string    `json:"title"`
		Name      string    `json:"name"`
	} `json:"data"`
}

// ReportsConfigured implements platform.ReportFetcher.
func (c *Client) ReportsConfigured() bool { return c.authenticated() }

// FetchReports implements platform.ReportFetcher.
// It iterates all 5 report type tabs, deduplicates by report ID, resolves
// missing Enterprise SRC program titles via /hacker/vulnerability/projects/submitted,
// converts UTC+8 timestamps to UTC, emits CNY payments, fetches
// /hacker/bugs/comments?bug_id={id} (best-effort) for reports whose marker
// changed up to maxDetails, and when ReportSyncOptions.IncludeBody is enabled,
// fetches write-ups from /hacker/bugs/detail/base?bug_id={id}. Internal notes
// are never kept.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return false, fmt.Errorf("vulbox: reports: %w", err)
	}

	seen := map[int64]bool{}
	titles := map[int64]string{}
	loadedSubmitted := map[int]bool{}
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
	for _, tab := range reportTabs {
		var pages platform.ReportPages
		for pageNo := 1; ; pageNo++ {
			if pageNo > maxPages {
				_ = flush()
				return false, fmt.Errorf("vulbox: reports tab %d exceeded %d pages", tab, maxPages)
			}
			var page pagedReports
			u := fmt.Sprintf("/hacker/vulnerability/list?status=0&type=%d&page=%d&per_page=50", tab, pageNo)
			if err := c.getJSON(ctx, u, nil, &page); err != nil {
				_ = flush()
				return false, fmt.Errorf("vulbox: reports tab %d page %d: %w", tab, pageNo, err)
			}

			pageSize := page.PerPage
			if pageSize <= 0 {
				pageSize = 50
			}
			more, err := platform.CheckReportPage(&pages, page.Data, func(item reportItemJSON) string {
				if item.ID.Int64() <= 0 {
					return ""
				}
				return strconv.FormatInt(item.ID.Int64(), 10)
			}, platform.ReportPageInfo{Total: page.Total, Pages: page.LastPage, PerPage: pageSize})
			if err != nil || (page.CurrentPage > 0 && page.CurrentPage != pageNo) {
				return false, errors.Join(fmt.Errorf("vulbox: incomplete report list for tab %d page %d", tab, pageNo), err, flush())
			}
			// Resolve missing program titles (especially Enterprise SRC tab 9 where
			// bug_firm_name is often empty) using /hacker/vulnerability/projects/submitted.
			if !loadedSubmitted[tab] && needsTitleLookup(page.Data, titles) {
				loadedSubmitted[tab] = true
				c.loadSubmittedProjectTitles(ctx, tab, titles)
			}

			for _, item := range page.Data {
				id := item.ID.Int64()
				if id <= 0 || seen[id] {
					continue
				}
				seen[id] = true
				r := c.convertReport(item, titles)
				if r.Key == "" || r.SubmittedAt.IsZero() {
					listErr = errors.New("vulbox: invalid submitted report")
					continue
				}
				if known[r.Key] != r.Marker && details < maxDetails {
					details++
					comments, ok, cerr := c.fetchReportComments(ctx, id)
					if cerr != nil {
						_ = flush()
						return false, cerr
					}
					if ok {
						applyBugComments(&r, comments, opt.IncludeComments)
						r.Detailed = true
					}
					if opt.IncludeBody {
						body, poc, impact, wok, werr := c.fetchReportWriteup(ctx, id)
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
				}
				batch = append(batch, r)
				if len(batch) >= 25 {
					if err := flush(); err != nil {
						return false, err
					}
				}
			}

			if !more {
				break
			}
		}
	}

	if err := flush(); err != nil {
		return false, err
	}
	return listErr == nil, listErr
}

func needsTitleLookup(items []reportItemJSON, titles map[int64]string) bool {
	for _, it := range items {
		tid := it.effectiveTID()
		if tid <= 0 {
			continue
		}
		if strings.TrimSpace(it.TaskTitle) == "" && strings.TrimSpace(it.ProjectName) == "" && titles[tid] == "" {
			return true
		}
	}
	return false
}

func (c *Client) loadSubmittedProjectTitles(ctx context.Context, tab int, into map[int64]string) {
	for pageNo := 1; pageNo <= 20; pageNo++ {
		var p submittedProjectsPage
		u := fmt.Sprintf("/hacker/vulnerability/projects/submitted?page=%d&per_page=100&type=%d", pageNo, tab)
		if err := c.getJSON(ctx, u, nil, &p); err != nil {
			c.log.Debug("vulbox: submitted projects lookup failed", "tab", tab, "page", pageNo, "err", err)
			return
		}
		for _, row := range p.Data {
			id := row.ID.Int64()
			if id <= 0 {
				id = row.TaskID.Int64()
			}
			if id <= 0 {
				id = row.BugTID.Int64()
			}
			title := firstNonEmpty(row.TaskTitle, row.Title, row.Name)
			if id > 0 && title != "" {
				into[id] = title
			}
		}
		if len(p.Data) == 0 || p.LastPage <= 0 || pageNo >= p.LastPage {
			break
		}
	}
}

func (c *Client) convertReport(item reportItemJSON, titles map[int64]string) platform.Report {
	id := item.ID.Int64()
	key := strconv.FormatInt(id, 10)
	tid := item.effectiveTID()

	progHandle := ""
	if tid > 0 {
		progHandle = strconv.FormatInt(tid, 10)
	}
	progName := firstNonEmpty(item.TaskTitle, item.ProjectName, titles[tid], item.BugFirmName)
	if progName == "" && progHandle != "" {
		if m, ok := c.getMeta(progHandle); ok && m.Title != "" {
			progName = m.Title
		}
	}

	status := item.effectiveStatus()
	state, waitingOn := mapReportState(status, item.BugValid)
	rawState := strings.TrimSpace(item.BugStatusDesc)
	if v := strings.TrimSpace(item.Valid); v != "" {
		if rawState != "" && rawState != v {
			rawState += " (" + v + ")"
		} else if rawState == "" {
			rawState = v
		}
	}

	sev := mapReportSeverity(item)
	sevLabel := strings.TrimSpace(item.BugFinalLevelName)

	submittedAt := parseCSTString(item.BugUpdata.String())
	if submittedAt == nil {
		submittedAt = parseCSTString(item.CreatedAt.String())
	}
	updatedAt := parseCSTString(item.UpdateAt.String())

	var triagedAt, approvedAt *time.Time
	if ts := item.BugAuditTime.Int64(); ts > 0 {
		t := time.Unix(ts, 0).UTC()
		triagedAt = &t
	}
	if ts := item.BugApproveTime.Int64(); ts > 0 {
		t := time.Unix(ts, 0).UTC()
		approvedAt = &t
	}

	bounty := item.BugMoney.Float64()
	if bounty <= 0 {
		bounty = item.BugAward.Float64()
	}
	bonus := item.BugActivityMoney.Float64()

	var payments []platform.ReportPayment
	var firstBountyAt *time.Time
	awardedAt := time.Time{}
	switch {
	case approvedAt != nil:
		awardedAt = *approvedAt
	case updatedAt != nil:
		awardedAt = *updatedAt
	case submittedAt != nil:
		awardedAt = *submittedAt
	}
	if bounty > 0 {
		payments = append(payments, platform.ReportPayment{
			Ref:       key + "-bounty",
			Kind:      "bounty",
			Amount:    bounty,
			Currency:  currencyCNY,
			AwardedAt: awardedAt,
		})
	}
	if bonus > 0 {
		payments = append(payments, platform.ReportPayment{
			Ref:       key + "-bonus",
			Kind:      "bonus",
			Amount:    bonus,
			Currency:  currencyCNY,
			AwardedAt: awardedAt,
		})
	}
	if len(payments) > 0 && !awardedAt.IsZero() {
		t := awardedAt
		firstBountyAt = &t
	}

	var closedAt *time.Time
	if isTerminalReportState(state) {
		switch {
		case updatedAt != nil:
			closedAt = updatedAt
		case approvedAt != nil:
			closedAt = approvedAt
		case triagedAt != nil:
			closedAt = triagedAt
		}
	}

	r := platform.Report{
		Key:            key,
		ProgramHandle:  progHandle,
		ProgramName:    progName,
		Title:          firstNonEmpty(item.BugTitle, item.BugTitleLong),
		URL:            fmt.Sprintf("%s/management/myBugs/detail/%d", c.user.String(), id),
		State:          state,
		RawState:       rawState,
		Severity:       sev,
		SeverityLabel:  sevLabel,
		TriagedAt:      triagedAt,
		FirstBountyAt:  firstBountyAt,
		ClosedAt:       closedAt,
		LastActivityAt: updatedAt,
		WaitingOn:      waitingOn,
		Detailed:       false,
		PaymentsKnown:  true,
		Payments:       payments,
		Marker:         fmt.Sprintf("%d|%d|%s|%.2f|%.2f|%s", status, item.BugValid, sev, bounty, bonus, item.UpdateAt.String()),
	}
	if submittedAt != nil {
		r.SubmittedAt = *submittedAt
	}

	// Allow-list metadata only (never write-ups).
	r.Raw, _ = json.Marshal(map[string]any{
		"id":                 id,
		"bug_long_id":        item.BugLongID,
		"bug_tid":            tid,
		"bug_type":           item.BugType,
		"bug_status":         status,
		"bug_valid":          item.BugValid,
		"bug_level":          item.BugLevel,
		"bug_quality":        item.BugQuality,
		"bug_money":          bounty,
		"bug_activity_money": bonus,
		"bug_total_score":    item.BugTotalScore.Int64(),
	})
	return r
}

type bugCommentActorJSON struct {
	Username string     `json:"username"`
	UserName string     `json:"user_name"`
	Nickname string     `json:"nickname"`
	Name     string     `json:"name"`
	Role     flexString `json:"role"`
	Type     flexString `json:"type"`
}

type bugCommentJSON struct {
	ID         flexInt64            `json:"id"`
	CommentID  flexInt64            `json:"comment_id"`
	UUID       flexString           `json:"uuid"`
	Content    string               `json:"content"`
	Comment    string               `json:"comment"`
	Body       string               `json:"body"`
	Message    string               `json:"message"`
	Text       string               `json:"text"`
	CreatedAt  flexString           `json:"created_at"`
	CreateTime flexString           `json:"create_time"`
	AddTime    flexString           `json:"add_time"`
	Time       flexString           `json:"time"`
	Internal   flexBool             `json:"internal"`
	IsInternal flexBool             `json:"is_internal"`
	Private    flexBool             `json:"private"`
	IsPrivate  flexBool             `json:"is_private"`
	Role       flexString           `json:"role"`
	UserType   flexString           `json:"user_type"`
	AuthorType flexString           `json:"author_type"`
	Identity   flexString           `json:"identity"`
	Type       flexString           `json:"type"`
	IsSelf     *flexBool            `json:"is_self"`
	IsHacker   *flexBool            `json:"is_hacker"`
	IsAuthor   *flexBool            `json:"is_author"`
	Username   string               `json:"username"`
	UserName   string               `json:"user_name"`
	Nickname   string               `json:"nickname"`
	Author     json.RawMessage      `json:"author"`
	User       *bugCommentActorJSON `json:"user"`
}

func (c *Client) fetchReportComments(ctx context.Context, bugID int64) ([]bugCommentJSON, bool, error) {
	path := fmt.Sprintf("/hacker/bugs/comments?bug_id=%d", bugID)
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, nil, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrMFARequired) || errors.Is(err, ErrInitPassword) || ctx.Err() != nil {
			return nil, false, err
		}
		var ae *apiError
		if errors.As(err, &ae) {
			return nil, true, nil
		}
		msg := err.Error()
		if strings.Contains(msg, "HTTP 404") || strings.Contains(msg, "HTTP 403") || strings.Contains(msg, "HTTP 405") {
			return nil, true, nil
		}
		c.log.Debug("vulbox: comments fetch unavailable", "bug_id", bugID, "err", err)
		return nil, false, nil
	}
	items, ok := decodeBugComments(raw)
	if !ok {
		c.log.Debug("vulbox: unexpected comments payload", "bug_id", bugID)
		return nil, false, nil
	}
	return items, true, nil
}

func decodeBugComments(raw json.RawMessage) ([]bugCommentJSON, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return nil, true
	}
	var direct []bugCommentJSON
	if json.Unmarshal(raw, &direct) == nil {
		return direct, true
	}
	var wrapped struct {
		Data     []bugCommentJSON `json:"data"`
		List     []bugCommentJSON `json:"list"`
		Comments []bugCommentJSON `json:"comments"`
		Items    []bugCommentJSON `json:"items"`
	}
	if json.Unmarshal(raw, &wrapped) == nil {
		switch {
		case wrapped.Data != nil:
			return wrapped.Data, true
		case wrapped.List != nil:
			return wrapped.List, true
		case wrapped.Comments != nil:
			return wrapped.Comments, true
		case wrapped.Items != nil:
			return wrapped.Items, true
		default:
			return nil, true
		}
	}
	return nil, false
}

type bugWriteupJSON struct {
	BugDetail   string `json:"bug_detail"`
	Detail      string `json:"detail"`
	Description string `json:"description"`
	BugDesc     string `json:"bug_desc"`
	Content     string `json:"content"`
	Body        string `json:"body"`
	BugPoc      string `json:"bug_poc"`
	Poc         string `json:"poc"`
	Proof       string `json:"proof"`
	Repro       string `json:"reproduction"`
	BugHarm     string `json:"bug_harm"`
	Harm        string `json:"harm"`
	Impact      string `json:"impact"`
}

func cleanVulboxRichText(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "<") && strings.Contains(s, ">") {
		if md := strings.TrimSpace(htmlToMarkdown(s)); md != "" {
			return md
		}
	}
	return s
}

func (c *Client) fetchReportWriteup(ctx context.Context, bugID int64) (body, poc, impact string, ok bool, err error) {
	path := fmt.Sprintf("/hacker/bugs/detail/base?bug_id=%d", bugID)
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, nil, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || errorsIsVulboxAuth(err) || ctx.Err() != nil {
			return "", "", "", false, err
		}
		c.log.Debug("vulbox: writeup fetch unavailable", "bug_id", bugID, "err", err)
		return "", "", "", false, nil
	}
	var flat bugWriteupJSON
	var wrapped struct {
		Data *bugWriteupJSON `json:"data"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Data != nil {
		flat = *wrapped.Data
	} else {
		_ = json.Unmarshal(raw, &flat)
	}
	return cleanVulboxRichText(firstNonEmpty(flat.BugDetail, flat.Detail, flat.Description, flat.BugDesc, flat.Content, flat.Body)),
		cleanVulboxRichText(firstNonEmpty(flat.BugPoc, flat.Poc, flat.Proof, flat.Repro)),
		cleanVulboxRichText(firstNonEmpty(flat.BugHarm, flat.Harm, flat.Impact)),
		true, nil
}

func errorsIsVulboxAuth(err error) bool {
	return errors.Is(err, ErrMFARequired) || errors.Is(err, ErrInitPassword)
}

func applyBugComments(r *platform.Report, comments []bugCommentJSON, includeBodies bool) {
	if len(comments) == 0 {
		return
	}
	var events []platform.ReportEvent
	for _, cm := range comments {
		if cm.Internal.Bool() || cm.IsInternal.Bool() || cm.Private.Bool() || cm.IsPrivate.Bool() {
			continue
		}
		typeLower := strings.ToLower(strings.TrimSpace(cm.Type.String()))
		if typeLower == "internal" || typeLower == "private" {
			continue
		}
		at := parseCSTString(firstNonEmpty(cm.CreatedAt.String(), cm.CreateTime.String(), cm.AddTime.String(), cm.Time.String()))
		if at == nil {
			continue
		}
		authorName, authorRoleHint := parseBugCommentAuthor(cm.Author)
		var userName, userRoleHint string
		if cm.User != nil {
			userName = firstNonEmpty(cm.User.Username, cm.User.UserName, cm.User.Nickname, cm.User.Name)
			userRoleHint = firstNonEmpty(cm.User.Role.String(), cm.User.Type.String())
		}
		author := firstNonEmpty(cm.Username, cm.UserName, cm.Nickname, authorName, userName)
		roleStr := strings.ToLower(firstNonEmpty(
			cm.Role.String(), cm.UserType.String(), cm.AuthorType.String(), cm.Identity.String(),
			cm.Type.String(), authorRoleHint, userRoleHint,
		))
		kind, role := classifyBugCommentRole(cm, roleStr)
		body := ""
		if includeBodies {
			body = platform.TrimEventBody(firstNonEmpty(cm.Content, cm.Comment, cm.Body, cm.Message, cm.Text))
		}
		extID := strings.TrimSpace(cm.UUID.String())
		if extID == "" {
			if id := cm.ID.Int64(); id > 0 {
				extID = strconv.FormatInt(id, 10)
			} else if cid := cm.CommentID.Int64(); cid > 0 {
				extID = strconv.FormatInt(cid, 10)
			}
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

func parseBugCommentAuthor(raw json.RawMessage) (name, role string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s), ""
	}
	var obj bugCommentActorJSON
	if json.Unmarshal(raw, &obj) == nil {
		return firstNonEmpty(obj.Username, obj.UserName, obj.Nickname, obj.Name), firstNonEmpty(obj.Role.String(), obj.Type.String())
	}
	return "", ""
}

func classifyBugCommentRole(cm bugCommentJSON, roleStr string) (kind, role string) {
	if (cm.IsSelf != nil && cm.IsSelf.Bool()) ||
		(cm.IsHacker != nil && cm.IsHacker.Bool()) ||
		(cm.IsAuthor != nil && cm.IsAuthor.Bool()) ||
		roleStr == "hacker" || roleStr == "whitehat" || roleStr == "researcher" ||
		roleStr == "reporter" || roleStr == "author" || roleStr == "self" || roleStr == "you" ||
		roleStr == "白帽子" || roleStr == "提交者" {
		return platform.EventCommentYou, platform.EventRoleYou
	}
	if strings.Contains(roleStr, "bot") || strings.Contains(roleStr, "system") ||
		strings.Contains(roleStr, "auto") || strings.Contains(roleStr, "系统") {
		return platform.EventCommentProgram, platform.EventRoleBot
	}
	if strings.Contains(roleStr, "triage") || strings.Contains(roleStr, "audit") ||
		strings.Contains(roleStr, "review") || strings.Contains(roleStr, "审核") {
		return platform.EventCommentProgram, platform.EventRoleTriage
	}
	if strings.Contains(roleStr, "staff") || strings.Contains(roleStr, "admin") ||
		strings.Contains(roleStr, "vulbox") || strings.Contains(roleStr, "客服") ||
		strings.Contains(roleStr, "运营") {
		return platform.EventCommentProgram, platform.EventRoleStaff
	}
	return platform.EventCommentProgram, platform.EventRoleProgram
}

func mapReportState(status, valid int) (state, waitingOn string) {
	switch status {
	case 1: // 待审阅
		return platform.ReportNew, "program"
	case 2: // 待确认
		return platform.ReportTriaged, "program"
	case 7: // 待补充
		return platform.ReportTriaged, "you"
	case 3: // 待关闭 (confirmed valid, pending close)
		if st, ok := mapIgnoredValidity(valid); ok {
			return st, ""
		}
		return platform.ReportAccepted, "program"
	case 4: // 已关闭
		if st, ok := mapIgnoredValidity(valid); ok {
			return st, ""
		}
		return platform.ReportResolved, ""
	case 5: // 已忽略
		if st, ok := mapIgnoredValidity(valid); ok {
			return st, ""
		}
		return platform.ReportNotApplicable, ""
	default:
		if st, ok := mapIgnoredValidity(valid); ok {
			return st, ""
		}
		return platform.ReportNew, ""
	}
}

func mapIgnoredValidity(valid int) (string, bool) {
	switch valid {
	case 2: // 重复漏洞
		return platform.ReportDuplicate, true
	case 3: // 超出范围
		return platform.ReportOutOfScope, true
	case 4: // 其他
		return platform.ReportInformative, true
	case 5: // 无法复现
		return platform.ReportNotApplicable, true
	default:
		return "", false
	}
}

func isTerminalReportState(state string) bool {
	switch state {
	case platform.ReportResolved, platform.ReportDuplicate, platform.ReportOutOfScope,
		platform.ReportInformative, platform.ReportNotApplicable, platform.ReportSpam:
		return true
	default:
		return false
	}
}

func mapReportSeverity(item reportItemJSON) string {
	for _, code := range []int{item.BugFinalLevel, item.BugLevel, item.BugLevelR, item.BugLevelY} {
		switch code {
		case 1:
			return platform.SeverityLow
		case 2:
			return platform.SeverityMedium
		case 3:
			return platform.SeverityHigh
		case 4:
			return platform.SeverityCritical
		}
	}
	return ""
}
