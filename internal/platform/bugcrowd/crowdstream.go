package bugcrowd

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Accepted reports: CrowdStream, the public activity feed on each brief,
// lists every accepted report without its details (verified live
// 2026-10-26):
//
//	GET /engagements/{code}/crowdstream.json?page=N   one program
//	GET /crowdstream.json?page=N                      every public program
//
// 20 items a page, with pagination_meta{total_pages,totalCount} and a
// cutoff_date_label: "6 months" for one program, "7 days" for all. Items
// come by their latest state (submission_state_date_text, "Accepted on" or
// "Disclosed on" a day), newest first: the reports accepted in the window,
// with older ones disclosed in it among them, then older disclosures back
// to 2017. Each item has the report's id, engagement_path, created_at
// (submitted, RFC 3339), accepted_at (a day: "23 Oct 2026"), closed_at
// (resolved, RFC 3339, or null), substate ("unresolved", "resolved"),
// priority (1 to 5), sometimes amount ("$600") and researcher_username.
// A report accepted long ago and resolved today stays where its acceptance
// put it, so resolutions only show up by reading a program's feed again.
// One request per 20 reports in the window: Indeed's 188 take ten.

type crowdstreamJSON struct {
	Cutoff  string     `json:"cutoff_date_label"`
	Results []itemJSON `json:"results"`
	Meta    struct {
		TotalPages int `json:"total_pages"`
	} `json:"pagination_meta"`
}

type itemJSON struct {
	ID         string  `json:"id"`
	Path       string  `json:"engagement_path"`
	Code       string  `json:"engagement_code"`
	CreatedAt  string  `json:"created_at"`
	AcceptedAt string  `json:"accepted_at"`
	ClosedAt   *string `json:"closed_at"`
	Substate   string  `json:"substate"`
	Priority   int     `json:"priority"`
	Amount     *string `json:"amount"`
	Researcher string  `json:"researcher_username"`
	Pinned     bool    `json:"is_pinned"`
	// StateDate is the latest state and its day, "Accepted on 23 Oct 2026"
	// or "Disclosed on 9 May 2024": the feed's order.
	StateDate string `json:"submission_state_date_text"`
}

// windowSlack keeps reports accepted on the window's first day, which the
// feed may count by its own clock.
const windowSlack = 48 * time.Hour

// FetchAccepted implements platform.AcceptedFetcher, to the last page or
// until save says stop: a page that reaches reports listed before the
// window says so (Past), and the reports in it accepted before the window
// are marked (BeforeWindow). A program whose feed can't be read at all is
// skipped without an error, unless the session or the WAF is the reason.
func (c *Client) FetchAccepted(ctx context.Context, p *platform.Program, maxPages int, save platform.AcceptedSaver) error {
	base := c.base.String() + "/crowdstream.json"
	what := "all programs"
	if p != nil {
		if _, ok := handleFromBrief("/engagements/" + p.Handle); !ok {
			return fmt.Errorf("bugcrowd: crowdstream: bad handle %q", p.Handle)
		}
		base = c.base.String() + "/engagements/" + p.Handle + "/crowdstream.json"
		what = p.Handle
	}
	for n := 1; n <= maxPages; n++ {
		var res crowdstreamJSON
		if err := c.getJSON(ctx, fmt.Sprintf("%s?page=%d", base, n), &res); err != nil {
			if p != nil && n == 1 && !fatal(err) {
				return nil // no CrowdStream (a legacy brief, a 404): nothing to save
			}
			return fmt.Errorf("bugcrowd: crowdstream %s page %d: %w", what, n, err)
		}
		more, err := save(c.acceptedPage(res))
		if err != nil || !more || len(res.Results) == 0 || n >= res.Meta.TotalPages {
			return err
		}
	}
	return nil
}

// acceptedPage converts one page. The feed is ordered by each report's
// latest state, so one accepted long ago but disclosed in the window sits
// among the window's reports: the page is Past once a report's state is
// before the window, not its acceptance (2026-11-29: Atlassian's feed had
// one accepted in January and disclosed in July, 83 window reports before
// its end).
func (c *Client) acceptedPage(res crowdstreamJSON) (page platform.AcceptedPage) {
	if since, ok := window(res.Cutoff, c.now()); ok {
		page.Since = since
	}
	for _, it := range res.Results {
		r, ok := it.report()
		if !ok {
			continue
		}
		if !page.Since.IsZero() {
			cut := page.Since.Add(-windowSlack)
			r.BeforeWindow = r.AcceptedAt.Before(cut)
			if it.stateDay(r.AcceptedAt).Before(cut) && !it.Pinned {
				page.Past = true
			}
		}
		page.Reports = append(page.Reports, r)
	}
	return page
}

// stateDay is the day of the item's latest state ("Disclosed on 9 May
// 2024"), or accepted if the feed doesn't say.
func (it itemJSON) stateDay(accepted time.Time) time.Time {
	_, day, ok := strings.Cut(it.StateDate, " on ")
	if !ok {
		return accepted
	}
	t, err := time.Parse("2 Jan 2006", strings.TrimSpace(day))
	if err != nil {
		return accepted
	}
	return t.UTC()
}

// report converts one item; ok is false for items without an ID, a
// program or an acceptance day.
func (it itemJSON) report() (platform.AcceptedReport, bool) {
	handle, ok := handleFromBrief(it.Path)
	if !ok {
		handle, ok = it.Code, it.Code != "" && !strings.ContainsAny(it.Code, "/?#")
	}
	accepted, err := time.Parse("2 Jan 2006", strings.TrimSpace(it.AcceptedAt))
	if !ok || it.ID == "" || err != nil {
		return platform.AcceptedReport{}, false
	}
	r := platform.AcceptedReport{ID: it.ID, ProgramHandle: handle, AcceptedAt: accepted.UTC(),
		Priority: it.Priority, Reporter: it.Researcher}
	if t, err := time.Parse(time.RFC3339, it.CreatedAt); err == nil {
		t = t.UTC()
		r.SubmittedAt = &t
	}
	if it.Substate == "resolved" && it.ClosedAt != nil {
		if t, err := time.Parse(time.RFC3339, *it.ClosedAt); err == nil {
			t = t.UTC()
			r.ResolvedAt = &t
		}
	}
	if r.Priority < 1 || r.Priority > 5 {
		r.Priority = 0
	}
	if it.Amount != nil {
		if v, _, err := money(*it.Amount); err == nil {
			r.Bounty = &v
		}
	}
	return r, true
}

// window turns a cutoff label like "6 months" or "7 days" into where the
// window starts.
func window(label string, now time.Time) (time.Time, bool) {
	n, unit, ok := strings.Cut(strings.TrimSpace(label), " ")
	v, err := strconv.Atoi(n)
	if !ok || err != nil || v <= 0 {
		return time.Time{}, false
	}
	now = now.UTC()
	switch strings.TrimSuffix(strings.ToLower(unit), "s") {
	case "day":
		return now.AddDate(0, 0, -v), true
	case "week":
		return now.AddDate(0, 0, -7*v), true
	case "month":
		return now.AddDate(0, -v, 0), true
	case "year":
		return now.AddDate(-v, 0, 0), true
	}
	return time.Time{}, false
}
