package bugcrowd

// The account's own reports (platform.ReportFetcher), from the JSON the
// web app's Submissions page reads (logged in; verified 2026-11-22):
//
//   - GET /submissions.json?sort[]=submitted-desc&draft[]=false&offset[]=N,
//     25 a page until meta.totalHits. The offset only works array-style
//     (offset[]=): plain offset= or page= give the first page again.
//   - For each report whose change marker moved since the last read:
//     GET /submissions/{uuid} (JSON with Accept: application/json; status,
//     reward, close date, and the activity feed's address), then that feed
//     (/{program}/submissions/{ref}/activities, newest first): state and
//     priority changes, rewards with their dates, who commented when, and
//     for a duplicate what it shows of the original (addBCOriginal).
//   - For a report whose VRT triage changed, its revisions
//     (/submissions/{id}/submission_revisions): the VRT entry submitted.
//
// So the first run costs two requests per report (three where the VRT
// changed; spread over runs by maxDetails), later ones only the changed
// reports'. At BC_RATE.
//
// Bugcrowd's feed gives the new priority when triage changes it, never the
// old one. A hunter picks a VRT entry rather than a priority, so the
// submitted severity is the default priority of the entry submitted: the
// report's own while its VRT never changed (the whole feed read, and no
// VRT change in it), else the one its revisions show (vrt.go; the VRT is
// one more request a run). Comment bodies and actor usernames/names are
// synced; the description, bug URL, and emails are never kept.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// ReportsConfigured implements platform.ReportFetcher: reports need a
// login or a session.
func (c *Client) ReportsConfigured() bool { return c.authenticated() }

type bcSubmissionJSON struct {
	SubmissionURL       string  `json:"submission_url"`
	ReferenceNumber     string  `json:"reference_number"`
	Title               string  `json:"title"`
	ProgramName         string  `json:"program_name"`
	EngagementName      string  `json:"engagement_name"`
	Substate            string  `json:"substate"`
	Duplicate           bool    `json:"duplicate"`
	Priority            *int    `json:"priority"`
	Points              *int    `json:"points"`
	CommentCount        int     `json:"comment_count"`
	SubmittedAt         *string `json:"submitted_at"`
	LastActivityDate    *string `json:"last_activity_date"`
	ResearcherUpdatedAt *string `json:"researcher_updated_at"`
	Draft               bool    `json:"draft"`
	RarOnCurrentUser    bool    `json:"rar_on_current_user"`
	BlockedByCurrent    bool    `json:"blocked_by_current_user"`
}

type bcDetailJSON struct {
	SubmissionHeader struct {
		ClosedAt *string `json:"closedAt"`
		Reward   *struct {
			Amount *string `json:"amount"`
		} `json:"reward"`
	} `json:"submissionHeader"`
	SubmissionData struct {
		ActivityFeedURL       string `json:"activityFeedUrl"`
		SubmissionDetailProps *struct {
			Submission *struct {
				VRTLineage     string `json:"vrt_lineage"`
				Priority       *int   `json:"priority"`
				RevisionURL    string `json:"revision_url"`
				Description    string `json:"description"`
				ProofOfConcept string `json:"proofOfConcept"`
				ProofSnake     string `json:"proof_of_concept"`
				Impact         string `json:"impact"`
				ExtraInfo      string `json:"extraInfo"`
				ExtraInfoSnake string `json:"extra_info"`
			} `json:"submission"`
		} `json:"submissionDetailProps"`
	} `json:"submissionData"`
}

const maxActivityPages = 10

type bcActivityJSON struct {
	Key               string  `json:"key"`
	UUID              string  `json:"uuid"`
	CreatedAt         *string `json:"created_at"`
	CreatedByStaff    bool    `json:"created_by_staff"`
	CreatedByCustomer bool    `json:"created_by_customer"`
	Actor             *struct {
		Username string `json:"username"`
		Name     string `json:"name"`
	} `json:"actor"`
	Params struct {
		Substate *string `json:"substate"`
		Priority *int    `json:"priority"`
		Amount   any     `json:"amount"`
		Message  *string `json:"message"`
		Body     *string `json:"body"`
		Comment  *string `json:"comment"`
		Reason   *string `json:"reason"`
		// Detail is an object on submission.duplicated (bcDuplicatedJSON),
		// a string on some other activities: read only where it's needed.
		Detail json.RawMessage `json:"detail"`
	} `json:"params"`
}

// bcOriginalJSON is what submission.duplicated shows about the original
// (verified 2026-12-08): its title, target, when it was submitted and its
// VRT entry's last part; never its ID, priority, state or bounty (its
// ID and reference number are null).
type bcDuplicatedJSON struct {
	DuplicateOf *bcOriginalJSON `json:"duplicate_of"`
}

type bcOriginalJSON struct {
	Title       string `json:"title"`
	Target      string `json:"target"`
	SubmittedAt string `json:"submitted_at"` // "27 May 2026 00:25:55 UTC"
	VRTID       string `json:"vrt_id"`
}

// bcRevisionsJSON is a submission's revisions (revision_url, verified
// 2026-12-08): for a changed VRT, a diff of the entry's ID path as
// submitted (the deleted line) and now (the inserted one), in HTML.
type bcRevisionsJSON struct {
	Revisions struct {
		VRT *struct {
			Original string `json:"original"`
		} `json:"VRT"`
	} `json:"revisions"`
}

// FetchReports implements platform.ReportFetcher.
func (c *Client) FetchReports(ctx context.Context, known map[string]string, maxDetails int, save platform.ReportsSaver) (bool, error) {
	if !c.authenticated() {
		return false, ErrSessionExpired
	}
	if err := c.ensureSession(ctx); err != nil {
		return false, fmt.Errorf("bugcrowd: reports: %w", err)
	}
	var list []bcSubmissionJSON
	var pages platform.ReportPages
	var listErr error
	for page := 1; ; page++ {
		if page > maxPages {
			listErr = fmt.Errorf("bugcrowd: reports exceeded %d pages", maxPages)
			break
		}
		var p struct {
			Submissions []bcSubmissionJSON `json:"submissions"`
			Meta        struct {
				TotalHits *int `json:"totalHits"`
			} `json:"meta"`
		}
		u := fmt.Sprintf("%s/submissions.json?sort%%5B%%5D=submitted-desc&draft%%5B%%5D=false&offset%%5B%%5D=%d", c.base, len(list))
		if err := c.getJSON(ctx, u, &p); err != nil {
			return false, fmt.Errorf("bugcrowd: list reports page %d: %w", page, err)
		}
		if p.Meta.TotalHits == nil || *p.Meta.TotalHits < 0 {
			listErr = errors.New("bugcrowd: missing report count")
			break
		}
		more, err := platform.CheckReportPage(&pages, p.Submissions, func(item bcSubmissionJSON) string { return item.SubmissionURL }, platform.ReportPageInfo{Total: *p.Meta.TotalHits})
		if err != nil || (*p.Meta.TotalHits == 0 && len(p.Submissions) > 0) {
			listErr = fmt.Errorf("bugcrowd: inconsistent report listing on page %d", page)
			break
		}
		list = append(list, p.Submissions...)
		if !more {
			break
		}
	}
	var batch []platform.Report
	details := 0
	var detailErr error
	vrt := &vrtReader{read: c.readVRT}
	for _, s := range list {
		r := convertBCSubmission(s)
		if s.Draft {
			continue
		}
		if r.Key == "" || r.SubmittedAt.IsZero() {
			listErr = errors.New("bugcrowd: invalid submitted report")
			continue
		}
		if known[r.Key] != r.Marker && details < maxDetails && detailErr == nil {
			details++
			if err := c.addBCDetail(ctx, &r, vrt); err != nil {
				if ctx.Err() != nil {
					return false, err
				}
				detailErr = fmt.Errorf("bugcrowd: report %s: %w", r.Key, err)
			}
		}
		batch = append(batch, r)
		if len(batch) == 25 {
			if err := save(ctx, batch); err != nil {
				return false, err
			}
			batch = nil
		}
	}
	if len(batch) > 0 {
		if err := save(ctx, batch); err != nil {
			return false, err
		}
	}
	return listErr == nil, errors.Join(listErr, detailErr, vrt.err)
}

var bcSubmissionPath = regexp.MustCompile(`/submissions/([0-9a-fA-F-]{8,})/?$`)

// bugcrowdStates maps a substate to HuntDeck's; a duplicate is one
// whatever the substate (which follows the original).
var bugcrowdStates = map[string]string{
	"nue":              platform.ReportNew,
	"new":              platform.ReportNew,
	"triaged":          platform.ReportTriaged,
	"unresolved":       platform.ReportAccepted,
	"resolved":         platform.ReportResolved,
	"wont_fix":         platform.ReportAcceptedRisk,
	"informational":    platform.ReportInformative,
	"not_applicable":   platform.ReportNotApplicable,
	"not_reproducible": platform.ReportNotApplicable,
	"out_of_scope":     platform.ReportOutOfScope,
}

func bcState(substate string, duplicate bool) string {
	if duplicate {
		return platform.ReportDuplicate
	}
	if s, ok := bugcrowdStates[substate]; ok {
		return s
	}
	return platform.ReportNew
}

func bcPriority(p *int) (sev, label string) {
	if p == nil || *p < 1 || *p > 5 {
		return "", ""
	}
	return []string{"", platform.SeverityCritical, platform.SeverityHigh, platform.SeverityMedium, platform.SeverityLow,
		platform.SeverityNone}[*p], "P" + strconv.Itoa(*p)
}

func bcTime(s *string) *time.Time {
	if s == nil || *s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, *s)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

func convertBCSubmission(s bcSubmissionJSON) platform.Report {
	m := bcSubmissionPath.FindStringSubmatch(s.SubmissionURL)
	if m == nil {
		return platform.Report{}
	}
	name := s.EngagementName
	if name == "" {
		name = s.ProgramName
	}
	r := platform.Report{
		Key:            m[1],
		ProgramName:    name,
		Title:          s.Title,
		URL:            defaultBaseURL + "/submissions/" + m[1],
		State:          bcState(s.Substate, s.Duplicate),
		RawState:       s.Substate,
		Comments:       s.CommentCount,
		LastActivityAt: bcTime(s.LastActivityDate),
	}
	if s.Duplicate {
		r.RawState += " (duplicate)"
	}
	r.Severity, r.SeverityLabel = bcPriority(s.Priority)
	if t := bcTime(s.SubmittedAt); t != nil {
		r.SubmittedAt = *t
	}
	if s.RarOnCurrentUser || s.BlockedByCurrent {
		r.WaitingOn = "you"
	}
	pr, pts := 0, 0
	if s.Priority != nil {
		pr = *s.Priority
	}
	if s.Points != nil {
		pts = *s.Points
	}
	r.Marker = fmt.Sprintf("%s|%t|%d|%d|%d|%s", s.Substate, s.Duplicate, pr, pts, s.CommentCount, str(s.LastActivityDate))
	r.Raw, _ = json.Marshal(map[string]any{"substate": s.Substate, "duplicate": s.Duplicate, "priority": s.Priority, "points": s.Points})
	return r
}

// vrtReader reads the taxonomy once a run, the first time a report needs
// it. A failure is kept in err (the run's error) and the reports go on
// without it: their submitted severity stays unknown.
type vrtReader struct {
	read  func(context.Context) (vrtTaxonomy, error)
	done  bool
	taxon vrtTaxonomy
	err   error
}

func (v *vrtReader) priority(ctx context.Context, lineage string) (int, bool) {
	if !v.load(ctx) {
		return 0, false
	}
	return v.taxon.priority(lineage)
}

// entryPriority is the default priority of the VRT entry named.
func (v *vrtReader) entryPriority(ctx context.Context, name string) (int, bool) {
	if !v.load(ctx) {
		return 0, false
	}
	return v.taxon.entryPriority(name)
}

// load reads the taxonomy the first time; false if it couldn't.
func (v *vrtReader) load(ctx context.Context) bool {
	if !v.done {
		v.done = true
		if v.taxon, v.err = v.read(ctx); v.err != nil {
			v.err = fmt.Errorf("bugcrowd: read the VRT: %w", v.err)
		}
	}
	return v.err == nil
}

// addBCDetail reads a report's page JSON and its activity feed.
func (c *Client) addBCDetail(ctx context.Context, r *platform.Report, vrt *vrtReader) error {
	var d bcDetailJSON
	if err := c.getJSON(ctx, c.base.String()+"/submissions/"+url.PathEscape(r.Key), &d); err != nil {
		return err
	}
	acts, err := c.fetchBCActivities(ctx, d.SubmissionData.ActivityFeedURL)
	if err != nil {
		return err
	}
	r.Detailed, r.PaymentsKnown = true, true
	opt := platform.ReportSyncOptionsFrom(ctx)
	var vrtLineage, revisionURL string
	var subPriority *int
	if d.SubmissionData.SubmissionDetailProps != nil && d.SubmissionData.SubmissionDetailProps.Submission != nil {
		sub := d.SubmissionData.SubmissionDetailProps.Submission
		vrtLineage = sub.VRTLineage
		subPriority = sub.Priority
		revisionURL = sub.RevisionURL
		if opt.IncludeBody {
			r.Body = platform.TrimReportBody(firstNonEmpty(strings.TrimSpace(sub.Description), strings.TrimSpace(sub.ExtraInfo), strings.TrimSpace(sub.ExtraInfoSnake)))
			r.PoC = platform.TrimReportBody(firstNonEmpty(strings.TrimSpace(sub.ProofOfConcept), strings.TrimSpace(sub.ProofSnake)))
			r.Impact = platform.TrimReportBody(strings.TrimSpace(sub.Impact))
		}
	}
	if opt.IncludeBody {
		r.BodySynced = true
	}
	r.ClosedAt = bcTime(d.SubmissionHeader.ClosedAt)
	slices.SortStableFunc(acts, func(a, b bcActivityJSON) int { return strings.Compare(str(a.CreatedAt), str(b.CreatedAt)) })
	changed, created, vrtMoved := false, false, false
	var original *bcOriginalJSON
	var dupAt *time.Time // when it was last marked a duplicate
	var prioritySet []bcPrioritySet
	var lastMove *time.Time // the last change of state
	lastComment := ""
	prevState := ""
	for _, a := range acts {
		at := bcTime(a.CreatedAt)
		if at == nil {
			continue
		}
		program := a.CreatedByStaff || a.CreatedByCustomer
		if program {
			if r.FirstResponseAt == nil {
				r.FirstResponseAt = at
			}
			r.LastProgramActivityAt = at
		}
		role := platform.EventRoleYou
		if a.CreatedByStaff {
			role = platform.EventRoleTriage
		} else if a.CreatedByCustomer {
			role = platform.EventRoleProgram
		}
		author := ""
		if a.Actor != nil {
			author = firstNonEmpty(strings.TrimSpace(a.Actor.Username), strings.TrimSpace(a.Actor.Name))
		}
		body := ""
		if opt.IncludeComments {
			body = platform.TrimEventBody(firstNonEmpty(
				strings.TrimSpace(str(a.Params.Message)),
				strings.TrimSpace(str(a.Params.Body)),
				strings.TrimSpace(str(a.Params.Comment)),
				strings.TrimSpace(str(a.Params.Reason)),
			))
		}
		switch a.Key {
		case "submission.created":
			created = true
		case "comment.created":
			kind := platform.EventCommentYou
			if program {
				kind, lastComment = platform.EventCommentProgram, "program"
			} else {
				lastComment = "you"
				r.LastHunterActivityAt = at
			}
			r.Events = append(r.Events, platform.ReportEvent{
				At: *at, Kind: kind,
				Author: author, AuthorRole: role, Body: body, ExternalID: a.UUID,
			})
		case "submission.transitioned":
			to := str(a.Params.Substate)
			r.Events = append(r.Events, platform.ReportEvent{
				At: *at, Kind: platform.EventState, From: prevState, To: to,
				Author: author, AuthorRole: role, Body: body, ExternalID: a.UUID,
			})
			prevState, lastMove = to, at
			if (to == "triaged" || to == "unresolved") && r.TriagedAt == nil {
				r.TriagedAt = at
			}
		case "submission.duplicated":
			r.Events = append(r.Events, platform.ReportEvent{
				At: *at, Kind: platform.EventState, From: prevState, To: "duplicate",
				Author: author, AuthorRole: role, Body: body, ExternalID: a.UUID,
			})
			lastMove = at
			var dup bcDuplicatedJSON
			if json.Unmarshal(a.Params.Detail, &dup) == nil && dup.DuplicateOf != nil {
				original, dupAt = dup.DuplicateOf, at // the last one, if it was moved
			}
		case "submission.priority_set", "submission.vrt_updated":
			vrtMoved = vrtMoved || a.Key == "submission.vrt_updated"
			if a.Params.Priority == nil {
				continue
			}
			changed = true
			prioritySet = append(prioritySet, bcPrioritySet{*at, *a.Params.Priority})
			sev, _ := bcPriority(a.Params.Priority)
			r.Events = append(r.Events, platform.ReportEvent{
				At: *at, Kind: platform.EventSeverity, To: sev,
				Author: author, AuthorRole: role, Body: body, ExternalID: a.UUID,
			})
		case "submission.reward_created":
			amount, cur, ok := bcMoney(a.Params.Amount)
			if !ok {
				continue
			}
			r.Payments = append(r.Payments, platform.ReportPayment{Ref: a.UUID, Kind: "bounty", Amount: amount, Currency: cur, AwardedAt: *at})
			r.Events = append(r.Events, platform.ReportEvent{
				At: *at, Kind: platform.EventBounty, To: "bounty",
				Author: author, AuthorRole: role, Body: body, ExternalID: a.UUID,
			})
			if r.FirstBountyAt == nil {
				r.FirstBountyAt = at
			}
		default:
			if body != "" {
				kind := platform.EventCommentYou
				if program {
					kind, lastComment = platform.EventCommentProgram, "program"
				} else {
					lastComment = "you"
					r.LastHunterActivityAt = at
				}
				r.Events = append(r.Events, platform.ReportEvent{
					At: *at, Kind: kind,
					Author: author, AuthorRole: role, Body: body, ExternalID: a.UUID,
				})
			}
		}
	}
	if len(r.Payments) == 0 && d.SubmissionHeader.Reward != nil {
		// The feed's first page didn't reach the reward: the total, dated
		// when the report closed (or was last active).
		if amount, cur, ok := bcMoney(str(d.SubmissionHeader.Reward.Amount)); ok {
			at := r.ClosedAt
			if at == nil {
				at = r.LastActivityAt
			}
			if at != nil {
				r.Payments = append(r.Payments, platform.ReportPayment{Ref: "total", Kind: "bounty", Amount: amount, Currency: cur, AwardedAt: *at})
				r.FirstBountyAt = at
			}
		}
	}
	if r.ClosedAt == nil && lastMove != nil && r.State != platform.ReportNew && r.State != platform.ReportTriaged && r.State != platform.ReportAccepted {
		r.ClosedAt = lastMove // the header has no close date for most rejected reports
	}
	r.SeverityChanged = changed
	v, err := c.reportVRT(ctx, vrtLineage, subPriority, revisionURL, created, vrtMoved, vrt)
	if err != nil {
		return err
	}
	r.VRT = v
	switch {
	case !changed:
		r.SubmittedSeverity = r.Severity
	case v != nil && v.SubmittedSeverity != "":
		r.SubmittedSeverity = v.SubmittedSeverity
	}
	if original != nil && r.State == platform.ReportDuplicate {
		addBCOriginal(ctx, r, *original, dupPriority(dupAt, prioritySet), vrt)
	}
	// Waiting on you only when Bugcrowd says so (a request for a response,
	// or a blocker on you); a staff comment may need nothing back.
	if r.WaitingOn == "" && lastComment == "you" && (r.State == platform.ReportNew || r.State == platform.ReportTriaged || r.State == platform.ReportAccepted) {
		r.WaitingOn = "program"
	}
	slices.SortStableFunc(r.Events, func(a, b platform.ReportEvent) int { return a.At.Compare(b.At) })
	return nil
}

// bcPrioritySet is a priority triage set on the report, and when.
type bcPrioritySet struct {
	at       time.Time
	priority int
}

// dupWindow is how close to the duplicate mark a priority triage set
// counts as set with it: Bugcrowd logs the two in the same second, give or
// take.
const dupWindow = 2 * time.Minute

// dupPriority is the priority triage set on the report as it marked it a
// duplicate (the last one set within dupWindow of it), or 0.
func dupPriority(dupAt *time.Time, set []bcPrioritySet) int {
	if dupAt == nil {
		return 0
	}
	p := 0
	for _, s := range set {
		if d := s.at.Sub(*dupAt); d >= -dupWindow && d <= dupWindow && s.priority >= 1 && s.priority <= 5 {
			p = s.priority
		}
	}
	return p
}

// addBCOriginal keeps what the duplicate's activity shows about the
// original. Bugcrowd shows no priority for it, but triage moves the
// duplicate to the original's VRT entry as it marks it, and the original's
// priority is that entry's default: its severity comes from there
// (OriginalFromBugType). Where the entry has no single default (its
// priority varies, as SSRF's does, or its name is ambiguous), it's the
// priority triage set on the duplicate as it marked it (atDup,
// OriginalFromTriage), else unknown.
func addBCOriginal(ctx context.Context, r *platform.Report, o bcOriginalJSON, atDup int, vrt *vrtReader) {
	out := &platform.ReportOriginal{}
	if t, err := time.Parse("2 Jan 2006 15:04:05 MST", strings.TrimSpace(o.SubmittedAt)); err == nil {
		t = t.UTC()
		out.SubmittedAt = &t
	} else if t := bcTime(&o.SubmittedAt); t != nil {
		out.SubmittedAt = t
	}
	if p, ok := vrt.entryPriority(ctx, o.VRTID); ok {
		out.Severity, _ = bcPriority(&p)
		out.SeverityFrom = platform.OriginalFromBugType
	} else if atDup != 0 {
		out.Severity, _ = bcPriority(&atDup)
		out.SeverityFrom = platform.OriginalFromTriage
	}
	out.Title, out.VRT, out.Target = strings.TrimSpace(o.Title), strings.TrimSpace(o.VRTID), strings.TrimSpace(o.Target)
	r.Original = out
}

// reportVRT is the report's VRT entry now and as submitted, with the
// severity each gives. Unchanged (the whole feed read, and no VRT change
// in it), the submitted entry is today's; changed, it's the one the
// submission's revisions show (one more request, only for such a report).
func (c *Client) reportVRT(ctx context.Context, lineage string, priority *int, revisions string, created, moved bool, vrt *vrtReader) (*platform.ReportVRT, error) {
	lineage = strings.Join(strings.Fields(lineage), " ")
	if lineage == "" {
		return nil, nil
	}
	out := &platform.ReportVRT{Now: lineage}
	out.NowSeverity, _ = bcPriority(priority)
	if p, ok := vrt.priority(ctx, lineage); ok && out.NowSeverity == "" {
		out.NowSeverity, _ = bcPriority(&p)
	}
	switch {
	case !moved && created:
		out.Submitted = lineage
		if p, ok := vrt.priority(ctx, lineage); ok {
			out.SubmittedSeverity, _ = bcPriority(&p)
		}
	case moved && revisions != "":
		u, err := c.sameSite(revisions)
		if err != nil {
			return nil, fmt.Errorf("revisions: %w", err)
		}
		var rv bcRevisionsJSON
		if err := c.getJSON(ctx, u, &rv); err != nil {
			return nil, fmt.Errorf("revisions: %w", err)
		}
		if rv.Revisions.VRT == nil {
			break
		}
		id := diffLine(rv.Revisions.VRT.Original, "del")
		if id == "" {
			break
		}
		out.Submitted = id // its ID path, where the taxonomy no longer has it
		if vrt.load(ctx) {
			if names, p, ok := vrt.taxon.lineageOfID(id); ok {
				out.Submitted = names
				if p != 0 {
					out.SubmittedSeverity, _ = bcPriority(&p)
				}
			}
		}
	}
	return out, nil
}

var (
	diffTag    = regexp.MustCompile(`<[^>]*>`)
	vrtIDShape = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*$`)
)

// diffLine is the text of a revisions diff's first line of the class
// given ("del" for the old value), or "" when it has none or it isn't a
// VRT ID path.
func diffLine(html, class string) string {
	start := strings.Index(html, `<li class="`+class+`">`)
	if start < 0 {
		return ""
	}
	rest := html[start:]
	if end := strings.Index(rest, "</li>"); end >= 0 {
		rest = rest[:end]
	}
	text := strings.Join(strings.Fields(diffTag.ReplaceAllString(rest, "")), "")
	if !vrtIDShape.MatchString(text) {
		return ""
	}
	return text
}

func (c *Client) fetchBCActivities(ctx context.Context, feedURL string) ([]bcActivityJSON, error) {
	feed, err := c.sameSite(feedURL)
	if err != nil {
		return nil, err
	}
	baseFeed, err := url.Parse(feed)
	if err != nil {
		return nil, fmt.Errorf("activity feed address: %w", err)
	}
	var acts []bcActivityJSON
	seen := map[string]bool{}
	totalPages := 1
	for page := 1; page <= totalPages && page <= maxActivityPages; page++ {
		reqURL := feed
		if page > 1 {
			u := *baseFeed
			q := u.Query()
			q.Set("page", strconv.Itoa(page))
			u.RawQuery = q.Encode()
			reqURL, err = c.sameSite(u.String())
			if err != nil {
				return nil, fmt.Errorf("activities page %d: %w", page, err)
			}
		}
		var f struct {
			Activities     []bcActivityJSON `json:"activities"`
			PaginationMeta struct {
				TotalPages  int `json:"totalPages"`
				CurrentPage int `json:"currentPage"`
			} `json:"paginationMeta"`
		}
		if err := c.getJSON(ctx, reqURL, &f); err != nil {
			return nil, fmt.Errorf("activities: %w", err)
		}
		for _, a := range f.Activities {
			if a.UUID != "" {
				if seen[a.UUID] {
					continue
				}
				seen[a.UUID] = true
			}
			acts = append(acts, a)
		}
		if f.PaginationMeta.TotalPages > totalPages {
			totalPages = min(f.PaginationMeta.TotalPages, maxActivityPages)
		}
		if len(f.Activities) == 0 || (f.PaginationMeta.CurrentPage > 0 && f.PaginationMeta.CurrentPage < page) {
			break
		}
	}
	return acts, nil
}

// sameSite checks an address Bugcrowd gave before the session goes to it.
func (c *Client) sameSite(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("no activity feed address")
	}
	u, err := c.base.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("activity feed address: %w", err)
	}
	if u.Scheme != c.base.Scheme || u.Host != c.base.Host {
		return "", fmt.Errorf("activity feed on unexpected host %q", u.Host)
	}
	return u.String(), nil
}

var bcCurrencies = map[string]string{"$": "USD", "€": "EUR", "£": "GBP", "A$": "AUD", "C$": "CAD", "CA$": "CAD", "AU$": "AUD"}

// bcMoney reads an amount as Bugcrowd shows it ("$1,234.50", "€500").
// Amounts in a currency it can't tell are skipped rather than guessed.
func bcMoney(v any) (float64, string, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, "", false
	}
	s = strings.TrimSpace(s)
	i := strings.IndexFunc(s, func(r rune) bool { return r >= '0' && r <= '9' })
	if i <= 0 {
		return 0, "", false
	}
	cur, ok := bcCurrencies[strings.TrimSpace(s[:i])]
	if !ok {
		if code := strings.TrimSpace(s[:i]); len(code) == 3 && strings.ToUpper(code) == code {
			cur, ok = code, true
		}
	}
	n, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(s[i:]), ",", ""), 64)
	if !ok || err != nil || n <= 0 {
		return 0, "", false
	}
	return n, cur, true
}

func str(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
