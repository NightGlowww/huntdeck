package hackerone

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

type gqlWindowStats struct {
	Signal           *float64 `json:"signal"`
	SignalPercentile *float64 `json:"signal_percentile"`
	Impact           *float64 `json:"impact"`
	ImpactPercentile *float64 `json:"impact_percentile"`
	Reputation       *int     `json:"reputation"`
	Rank             *int     `json:"rank"`
}

func (w gqlWindowStats) toPlatform() platform.ResearcherWindowStats {
	return platform.ResearcherWindowStats{
		Signal:           w.Signal,
		SignalPercentile: roundIntPtr(w.SignalPercentile),
		Impact:           w.Impact,
		ImpactPercentile: roundIntPtr(w.ImpactPercentile),
		Reputation:       w.Reputation,
		Rank:             w.Rank,
	}
}

func roundIntPtr(v *float64) *int {
	if v == nil {
		return nil
	}
	n := int(math.Round(*v))
	return &n
}

const researcherStatsCombinedQuery = `query ResearcherStats {
  me {
    id
    username
    signal
    signal_percentile
    impact
    impact_percentile
    reputation
    rank
    trial_report_reset_process
    last_90_days: statistics_snapshot(snapshot_type: last_90_days) {
      signal
      signal_percentile
      impact
      impact_percentile
      reputation
      rank
    }
    past_year: statistics_snapshot(snapshot_type: past_year) {
      signal
      signal_percentile
      impact
      impact_percentile
      reputation
      rank
    }
  }
}`

const researcherStatsAllTimeQuery = `query ResearcherStatsAllTime {
  me {
    id
    username
    signal
    signal_percentile
    impact
    impact_percentile
    reputation
    rank
  }
}`

const researcherStatsSnapshotQuery = `query UserProfileStatsCardSnapshot($username: String!, $snapshotType: UserStatisticsSnapshotTypeEnum!) {
  user(username: $username) {
    id
    statistics_snapshot(snapshot_type: $snapshotType) {
      signal
      signal_percentile
      impact
      impact_percentile
      reputation
      rank
    }
  }
}`

const defaultQuotaHandle = "security"

// SetQuotaHandle sets the program handle used to query per-researcher
// submission quota. Empty values are ignored.
func (c *Client) SetQuotaHandle(handle string) {
	handle = strings.TrimSpace(handle)
	if handle == "" {
		return
	}
	c.quotaMu.Lock()
	c.quotaHandle = handle
	c.quotaMu.Unlock()
}

func (c *Client) effectiveQuotaHandle() string {
	c.quotaMu.Lock()
	h := c.quotaHandle
	c.quotaMu.Unlock()
	if h == "" {
		return defaultQuotaHandle
	}
	return h
}

const researcherTrialResetQuery = `query ResearcherTrialReset {
  me {
    id
    trial_report_reset_process
  }
}`

const researcherSubmissionQuotaQuery = `query ResearcherSubmissionQuota($handle: String!) {
  me {
    id
    remaining_reports(team_handle: $handle)
    exhaustion_reason(team_handle: $handle)
    subject_to_signal_requirement(team_handle: $handle)
  }
}`

const researcherVerificationQuery = `query ResearcherVerification {
  me {
    id
    identity_verified
    cleared
  }
}`

const researcherIdentityVerifiedQuery = `query ResearcherIdentityVerified {
  me {
    id
    identity_verified
  }
}`

// FetchResearcherStats reads the signed-in user's Signal, Impact,
// Reputation and Rank across 90 days, past year and all time via the
// website GraphQL endpoint, plus best-effort submission quota.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.loggedIn() {
		return platform.ResearcherStats{}, ErrNoSession
	}
	var data struct {
		Me *struct {
			ID                 string          `json:"id"`
			Username           string          `json:"username"`
			Signal             *float64        `json:"signal"`
			SignalPercentile   *float64        `json:"signal_percentile"`
			Impact             *float64        `json:"impact"`
			ImpactPercentile   *float64        `json:"impact_percentile"`
			Reputation         *int            `json:"reputation"`
			Rank               *int            `json:"rank"`
			TrialResetOnTriage *bool           `json:"trial_report_reset_process"`
			Last90Days         *gqlWindowStats `json:"last_90_days"`
			PastYear           *gqlWindowStats `json:"past_year"`
		} `json:"me"`
	}
	var out platform.ResearcherStats
	err := c.webGraphQL(ctx, researcherStatsCombinedQuery, nil, &data, func() bool { return data.Me != nil })
	if err != nil {
		if strings.Contains(err.Error(), "graphql:") {
			out, err = c.fetchResearcherStatsSeparate(ctx)
			if err != nil {
				return platform.ResearcherStats{}, err
			}
			c.fetchSubmissionQuota(ctx, &out)
			c.fetchVerificationStatus(ctx, &out)
			return out, nil
		}
		return platform.ResearcherStats{}, fmt.Errorf("hackerone: researcher stats: %w", err)
	}
	if data.Me == nil {
		return platform.ResearcherStats{}, errors.New("hackerone: researcher stats: the website session isn't signed in")
	}
	out = platform.ResearcherStats{
		Username:           strings.TrimSpace(data.Me.Username),
		TrialResetOnTriage: data.Me.TrialResetOnTriage,
		AllTime: gqlWindowStats{
			Signal:           data.Me.Signal,
			SignalPercentile: data.Me.SignalPercentile,
			Impact:           data.Me.Impact,
			ImpactPercentile: data.Me.ImpactPercentile,
			Reputation:       data.Me.Reputation,
			Rank:             data.Me.Rank,
		}.toPlatform(),
	}
	if data.Me.Last90Days != nil {
		out.Last90Days = data.Me.Last90Days.toPlatform()
	}
	if data.Me.PastYear != nil {
		out.PastYear = data.Me.PastYear.toPlatform()
	}
	if out.Username != "" {
		out.ProfileURL = "https://hackerone.com/" + out.Username
	}
	c.fetchSubmissionQuota(ctx, &out)
	c.fetchVerificationStatus(ctx, &out)
	return out, nil
}

func (c *Client) fetchResearcherStatsSeparate(ctx context.Context) (platform.ResearcherStats, error) {
	var allData struct {
		Me *struct {
			ID string `json:"id"`
			gqlWindowStats
			Username           string `json:"username"`
			TrialResetOnTriage *bool  `json:"trial_report_reset_process"`
		} `json:"me"`
	}
	if err := c.webGraphQL(ctx, researcherStatsAllTimeQuery, nil, &allData, func() bool { return allData.Me != nil }); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("hackerone: researcher stats: %w", err)
	}
	if allData.Me == nil {
		return platform.ResearcherStats{}, errors.New("hackerone: researcher stats: the website session isn't signed in")
	}
	out := platform.ResearcherStats{
		Username:           strings.TrimSpace(allData.Me.Username),
		ProfileURL:         "",
		TrialResetOnTriage: allData.Me.TrialResetOnTriage,
		AllTime:            allData.Me.toPlatform(),
	}
	if out.TrialResetOnTriage == nil {
		var tData struct {
			Me *struct {
				ID                 string `json:"id"`
				TrialResetOnTriage *bool  `json:"trial_report_reset_process"`
			} `json:"me"`
		}
		if err := c.webGraphQL(ctx, researcherTrialResetQuery, nil, &tData, nil); err == nil && tData.Me != nil {
			out.TrialResetOnTriage = tData.Me.TrialResetOnTriage
		}
	}
	if out.Username == "" {
		return out, nil
	}
	out.ProfileURL = "https://hackerone.com/" + out.Username
	for _, snap := range []struct {
		typ string
		dst *platform.ResearcherWindowStats
	}{
		{"last_90_days", &out.Last90Days},
		{"past_year", &out.PastYear},
	} {
		var sData struct {
			User *struct {
				Snapshot *gqlWindowStats `json:"statistics_snapshot"`
			} `json:"user"`
		}
		vars := map[string]any{"username": out.Username, "snapshotType": snap.typ}
		if err := c.webGraphQL(ctx, researcherStatsSnapshotQuery, vars, &sData, nil); err != nil {
			return platform.ResearcherStats{}, fmt.Errorf("hackerone: researcher stats (%s): %w", snap.typ, err)
		}
		if sData.User != nil && sData.User.Snapshot != nil {
			*snap.dst = sData.User.Snapshot.toPlatform()
		}
	}
	return out, nil
}

// fetchSubmissionQuota queries per-researcher submission quota best-effort.
// Any GraphQL error, null response, or partial failure is ignored so
// researcher stats never fail because of quota field availability.
func (c *Client) fetchSubmissionQuota(ctx context.Context, out *platform.ResearcherStats) {
	var qData struct {
		Me *struct {
			ID                         string  `json:"id"`
			RemainingReports           *int    `json:"remaining_reports"`
			ExhaustionReason           *string `json:"exhaustion_reason"`
			SubjectToSignalRequirement *bool   `json:"subject_to_signal_requirement"`
		} `json:"me"`
	}
	vars := map[string]any{"handle": c.effectiveQuotaHandle()}
	if err := c.webGraphQL(ctx, researcherSubmissionQuotaQuery, vars, &qData, nil); err != nil || qData.Me == nil {
		return
	}
	out.RemainingReports = qData.Me.RemainingReports
	if qData.Me.ExhaustionReason != nil {
		out.ExhaustionReason = strings.TrimSpace(*qData.Me.ExhaustionReason)
	}
	out.SubjectToSignalReq = qData.Me.SubjectToSignalRequirement
}

// fetchVerificationStatus queries identity_verified and cleared best-effort,
// falling back to identity_verified alone if cleared is unavailable in the schema.
func (c *Client) fetchVerificationStatus(ctx context.Context, out *platform.ResearcherStats) {
	if ctx.Err() != nil {
		return
	}
	var vData struct {
		Me *struct {
			ID               string `json:"id"`
			IdentityVerified *bool  `json:"identity_verified"`
			Cleared          *bool  `json:"cleared"`
		} `json:"me"`
	}
	err := c.webGraphQL(ctx, researcherVerificationQuery, nil, &vData, nil)
	if err == nil && vData.Me != nil {
		out.Verified = vData.Me.IdentityVerified
		if vData.Me.Cleared != nil {
			out.SanctionCleared = vData.Me.Cleared
			if out.Verified == nil && *vData.Me.Cleared {
				v := true
				out.Verified = &v
			}
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "graphql:") || ctx.Err() != nil {
		return
	}
	var idData struct {
		Me *struct {
			ID               string `json:"id"`
			IdentityVerified *bool  `json:"identity_verified"`
		} `json:"me"`
	}
	if err := c.webGraphQL(ctx, researcherIdentityVerifiedQuery, nil, &idData, nil); err == nil && idData.Me != nil {
		out.Verified = idData.Me.IdentityVerified
	}
}
