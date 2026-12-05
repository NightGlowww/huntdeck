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

// SetKnownUsername stores the researcher's HackerOne username so standing
// and verification status can still be refreshed via the public profile query
// when the website session cookie is unavailable or expired.
func (c *Client) SetKnownUsername(username string) {
	username = strings.TrimSpace(username)
	if username == "" {
		return
	}
	c.quotaMu.Lock()
	c.knownUsername = username
	c.quotaMu.Unlock()
}

func (c *Client) effectiveKnownUsername() string {
	c.quotaMu.Lock()
	u := c.knownUsername
	c.quotaMu.Unlock()
	return u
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

type gqlUserIdentity struct {
	IdentityVerified *bool `json:"identity_verified"`
	Cleared          *bool `json:"cleared"`
}

const researcherVerificationQuery = `query ResearcherVerification {
  me {
    id
    verified
    cleared
    user_identity {
      identity_verified
      cleared
    }
  }
}`

const researcherIdentityVerifiedQuery = `query ResearcherIdentityVerified {
  me {
    id
    verified
    cleared
  }
}`

const researcherPublicProfileQuery = `query ResearcherPublicProfile($username: String!) {
  user(username: $username) {
    id
    username
    verified
    cleared
    user_identity {
      identity_verified
      cleared
    }
    signal
    signal_percentile
    impact
    impact_percentile
    reputation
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

// FetchResearcherStats reads the signed-in user's Signal, Impact,
// Reputation and Rank across 90 days, past year and all time via the
// website GraphQL endpoint, plus best-effort submission quota. When no live
// website session is available, it falls back to querying the public
// researcher profile if a known username was supplied via SetKnownUsername.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.loggedIn() {
		if u := c.effectiveKnownUsername(); u != "" {
			return c.fetchPublicResearcherStats(ctx, u)
		}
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
				if u := c.effectiveKnownUsername(); u != "" && ctx.Err() == nil {
					if pub, pubErr := c.fetchPublicResearcherStats(ctx, u); pubErr == nil {
						return pub, nil
					}
				}
				return platform.ResearcherStats{}, err
			}
			c.fetchSubmissionQuota(ctx, &out)
			c.fetchVerificationStatus(ctx, &out)
			return out, nil
		}
		if u := c.effectiveKnownUsername(); u != "" && ctx.Err() == nil {
			if pub, pubErr := c.fetchPublicResearcherStats(ctx, u); pubErr == nil {
				return pub, nil
			}
		}
		return platform.ResearcherStats{}, fmt.Errorf("hackerone: researcher stats: %w", err)
	}
	if data.Me == nil {
		if u := c.effectiveKnownUsername(); u != "" && ctx.Err() == nil {
			if pub, pubErr := c.fetchPublicResearcherStats(ctx, u); pubErr == nil {
				return pub, nil
			}
		}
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

func applyH1Verification(out *platform.ResearcherStats, verified, cleared *bool, identity *gqlUserIdentity) {
	if identity != nil {
		if identity.IdentityVerified != nil {
			out.Verified = identity.IdentityVerified
		}
		if identity.Cleared != nil {
			out.SanctionCleared = identity.Cleared
		}
	}
	if out.Verified == nil && verified != nil {
		out.Verified = verified
	}
	if out.SanctionCleared == nil && cleared != nil {
		out.SanctionCleared = cleared
	}
	if out.Verified == nil && out.SanctionCleared != nil && *out.SanctionCleared {
		v := true
		out.Verified = &v
	}
}

func (c *Client) fetchPublicResearcherStats(ctx context.Context, username string) (platform.ResearcherStats, error) {
	var pubData struct {
		User *struct {
			ID               string           `json:"id"`
			Username         string           `json:"username"`
			Verified         *bool            `json:"verified"`
			Cleared          *bool            `json:"cleared"`
			UserIdentity     *gqlUserIdentity `json:"user_identity"`
			Signal           *float64         `json:"signal"`
			SignalPercentile *float64         `json:"signal_percentile"`
			Impact           *float64         `json:"impact"`
			ImpactPercentile *float64         `json:"impact_percentile"`
			Reputation       *int             `json:"reputation"`
			Last90Days       *gqlWindowStats  `json:"last_90_days"`
			PastYear         *gqlWindowStats  `json:"past_year"`
		} `json:"user"`
	}
	vars := map[string]any{"username": username}
	if _, err := c.gql(ctx, false, researcherPublicProfileQuery, vars, 0, &pubData); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("hackerone: public researcher stats: %w", err)
	}
	if pubData.User == nil {
		return platform.ResearcherStats{}, errors.New("hackerone: public researcher stats: user not found")
	}
	u := strings.TrimSpace(pubData.User.Username)
	if u == "" {
		u = username
	}
	out := platform.ResearcherStats{
		Username:   u,
		ProfileURL: "https://hackerone.com/" + u,
		AllTime: gqlWindowStats{
			Signal:           pubData.User.Signal,
			SignalPercentile: pubData.User.SignalPercentile,
			Impact:           pubData.User.Impact,
			ImpactPercentile: pubData.User.ImpactPercentile,
			Reputation:       pubData.User.Reputation,
		}.toPlatform(),
	}
	if pubData.User.Last90Days != nil {
		out.Last90Days = pubData.User.Last90Days.toPlatform()
	}
	if pubData.User.PastYear != nil {
		out.PastYear = pubData.User.PastYear.toPlatform()
	}
	applyH1Verification(&out, pubData.User.Verified, pubData.User.Cleared, pubData.User.UserIdentity)
	return out, nil
}

// fetchVerificationStatus queries verified, cleared and user_identity best-effort,
// falling back to verified/cleared alone if user_identity is unavailable in the schema.
func (c *Client) fetchVerificationStatus(ctx context.Context, out *platform.ResearcherStats) {
	if ctx.Err() != nil {
		return
	}
	var vData struct {
		Me *struct {
			ID           string           `json:"id"`
			Verified     *bool            `json:"verified"`
			Cleared      *bool            `json:"cleared"`
			UserIdentity *gqlUserIdentity `json:"user_identity"`
		} `json:"me"`
	}
	err := c.webGraphQL(ctx, researcherVerificationQuery, nil, &vData, nil)
	if err == nil && vData.Me != nil {
		applyH1Verification(out, vData.Me.Verified, vData.Me.Cleared, vData.Me.UserIdentity)
		return
	}
	if err == nil || !strings.Contains(err.Error(), "graphql:") || ctx.Err() != nil {
		return
	}
	var idData struct {
		Me *struct {
			ID       string `json:"id"`
			Verified *bool  `json:"verified"`
			Cleared  *bool  `json:"cleared"`
		} `json:"me"`
	}
	if err := c.webGraphQL(ctx, researcherIdentityVerifiedQuery, nil, &idData, nil); err == nil && idData.Me != nil {
		applyH1Verification(out, idData.Me.Verified, idData.Me.Cleared, nil)
	}
}
