package bugcrowd

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
)

// SubmissionCaps is what Bugcrowd allows this account to submit, read from the
// engagement's submission page.
//
// It is account-wide, not per engagement - "accounts are currently capped at
// six submissions per 7-day period" - but the page is where Bugcrowd renders it,
// inside a "submissionThrottleCaps" object in the HTML. There is no API for it:
// the researcher API's own submission endpoint only fails once the cap is hit.
type SubmissionCaps struct {
	Reason           string  `json:"reason"`
	WeeklyCap        int     `json:"weeklyCap"`
	WeeklyRemaining  int     `json:"weeklyRemaining"`
	WeeklyNextSlotAt string  `json:"weeklyNextSlotAt"`
	OpenLimit        *int    `json:"openLimit"`
	AtCap            bool    `json:"atCap"`
	AcceptanceRate   float64 `json:"acceptanceRate"`
	Threshold        float64 `json:"threshold"`
	EvaluatedCount   int     `json:"evaluatedCount"`
	MinEvaluated     int     `json:"minEvaluated"`
	WindowDays       int     `json:"evaluationWindowDays"`
	EarliestLiftAt   string  `json:"earliestLiftAt"`
}

// SubmissionCaps reads the caps from one engagement's submission page. The
// handle only has to exist and be visible to this account: the numbers are the
// account's.
func (c *Client) SubmissionCaps(ctx context.Context, handle string) (SubmissionCaps, error) {
	var caps SubmissionCaps
	if handle == "" {
		return caps, fmt.Errorf("bugcrowd: submission caps need an engagement handle")
	}
	u := c.base.ResolveReference(&url.URL{Path: "/engagements/" + handle + "/submissions/new"}).String()
	res, err := c.get(ctx, u, "text/html")
	if err != nil {
		return caps, err
	}
	if res.StatusCode != http.StatusOK {
		return caps, fmt.Errorf("bugcrowd: submission page: HTTP %d", res.StatusCode)
	}
	body := string(res.Body)
	caps, err = ParseSubmissionCaps(body)
	if err != nil {
		if (c.okta != nil && strings.Contains(body, c.okta.Hostname())) ||
			strings.Contains(body, "okta-sign-in") ||
			strings.Contains(body, "/oauth2/default/") ||
			strings.Contains(body, "<title>Bugcrowd - Sign In</title>") {
			return caps, fmt.Errorf("bugcrowd: session is not signed in")
		}
		return caps, err
	}
	return caps, nil
}

// ParseSubmissionCaps finds the caps object in a submission page. It is separate
// from the request so a fixture can prove the shape: Bugcrowd writes the object
// into an attribute, so every quote in it arrives as &quot;.
func ParseSubmissionCaps(page string) (SubmissionCaps, error) {
	var caps SubmissionCaps
	page = html.UnescapeString(page)
	const key = `"submissionThrottleCaps":`
	i := strings.Index(page, key)
	if i < 0 {
		return caps, fmt.Errorf("bugcrowd: no submissionThrottleCaps on the page")
	}
	rest := strings.TrimLeft(page[i+len(key):], " \t\r\n")
	if !strings.HasPrefix(rest, "{") {
		return caps, fmt.Errorf("bugcrowd: submissionThrottleCaps is not an object")
	}
	if err := json.NewDecoder(strings.NewReader(rest)).Decode(&caps); err != nil {
		return caps, fmt.Errorf("bugcrowd: submission caps: %w", err)
	}
	if caps.empty() {
		return SubmissionCaps{}, fmt.Errorf("bugcrowd: submissionThrottleCaps is empty")
	}
	return caps, nil
}

func (c SubmissionCaps) empty() bool {
	return c.WeeklyCap <= 0 &&
		c.WeeklyRemaining <= 0 &&
		c.EvaluatedCount <= 0 &&
		c.WindowDays <= 0 &&
		c.MinEvaluated <= 0 &&
		c.Threshold == 0 &&
		c.AcceptanceRate == 0 &&
		c.Reason == "" &&
		!c.AtCap &&
		c.OpenLimit == nil &&
		c.WeeklyNextSlotAt == "" &&
		c.EarliestLiftAt == ""
}
