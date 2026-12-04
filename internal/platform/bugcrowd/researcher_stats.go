package bugcrowd

import (
	"context"
	"errors"
	"fmt"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

// SetCapHandle seeds the engagement handle used to read account-wide submission
// caps before a listing has run.
func (c *Client) SetCapHandle(handle string) {
	if handle == "" {
		return
	}
	c.rankMu.Lock()
	if c.capHandle == "" {
		c.capHandle = handle
	}
	c.rankMu.Unlock()
}

func (c *Client) submissionCapHandle() string {
	c.rankMu.Lock()
	defer c.rankMu.Unlock()
	return c.capHandle
}

// FetchResearcherStats reads account-wide Bugcrowd submission allowance and
// accuracy rate from an open engagement submission page.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("bugcrowd: researcher stats: %w", platform.ErrNoWebLogin)
	}
	handle := c.submissionCapHandle()
	if handle == "" {
		return platform.ResearcherStats{}, errors.New("bugcrowd: researcher stats: no open program handle available yet")
	}
	caps, err := c.SubmissionCaps(ctx, handle)
	if err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("bugcrowd: researcher stats: %w", err)
	}
	rate := caps.AcceptanceRate
	thresh := caps.Threshold
	wcap := caps.WeeklyCap
	wrem := caps.WeeklyRemaining
	atCap := caps.AtCap
	eval := caps.EvaluatedCount
	minEval := caps.MinEvaluated
	win := caps.WindowDays
	return platform.ResearcherStats{
		ProfileURL:          c.base.String() + "/dashboard",
		AcceptanceRate:      &rate,
		AcceptanceThreshold: &thresh,
		WeeklyCap:           &wcap,
		WeeklyRemaining:     &wrem,
		WeeklyNextSlotAt:    caps.WeeklyNextSlotAt,
		OpenLimit:           caps.OpenLimit,
		AtCap:               &atCap,
		CapReason:           caps.Reason,
		CapLiftAt:           caps.EarliestLiftAt,
		EvaluatedCount:      &eval,
		MinEvaluated:        &minEval,
		EvaluationWindow:    &win,
	}, nil
}
