package bugcrowd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

const maxCapHandles = 6

// SetCapHandle seeds a single engagement handle used to read account-wide
// submission caps before a listing has run.
func (c *Client) SetCapHandle(handle string) {
	c.SetCapHandles([]string{handle})
}

// SetCapHandles merges deduplicated open engagement handles (preserving existing
// order so a previously promoted working handle stays first) up to maxCapHandles.
func (c *Client) SetCapHandles(handles []string) {
	c.rankMu.Lock()
	c.mergeCapHandlesLocked(handles)
	c.rankMu.Unlock()
}

func (c *Client) mergeCapHandlesLocked(handles []string) {
	for _, raw := range handles {
		h := strings.TrimSpace(raw)
		if h == "" || slices.Contains(c.capHandles, h) {
			continue
		}
		c.capHandles = append(c.capHandles, h)
		if len(c.capHandles) >= maxCapHandles {
			break
		}
	}
}

func (c *Client) promoteCapHandle(handle string) {
	c.rankMu.Lock()
	defer c.rankMu.Unlock()
	i := slices.Index(c.capHandles, handle)
	if i <= 0 {
		return
	}
	copy(c.capHandles[1:i+1], c.capHandles[:i])
	c.capHandles[0] = handle
}

func (c *Client) submissionCapHandles() []string {
	c.rankMu.Lock()
	defer c.rankMu.Unlock()
	return slices.Clone(c.capHandles)
}

// FetchResearcherStats reads account-wide Bugcrowd submission allowance and
// accuracy rate from an open engagement submission page, falling back across
// candidate handles when one engagement does not publish submissionThrottleCaps.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("bugcrowd: researcher stats: %w", platform.ErrNoWebLogin)
	}
	handles := c.submissionCapHandles()
	if len(handles) == 0 {
		return platform.ResearcherStats{}, errors.New("bugcrowd: researcher stats: no open program handle available yet")
	}
	var caps SubmissionCaps
	var err error
	tried := 0
	for _, h := range handles {
		if tried >= 5 {
			break
		}
		tried++
		caps, err = c.SubmissionCaps(ctx, h)
		if err == nil {
			c.promoteCapHandle(h)
			break
		}
		if ctx.Err() != nil {
			return platform.ResearcherStats{}, fmt.Errorf("bugcrowd: researcher stats: %w", ctx.Err())
		}
	}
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
