package vulbox

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

type homeUserInfoResp struct {
	Logged flexBool `json:"logged"`
	User   struct {
		Username string `json:"username"`
	} `json:"user"`
	Statistics struct {
		Ranking        flexString `json:"ranking"`
		SeasonScore    *flexInt64 `json:"season_score"`
		BugCount       *flexInt64 `json:"bug_count"`
		BugConfirmRate flexString `json:"bug_confirm_rate"`
		MonthBounty    flexString `json:"month_bounty"`
	} `json:"statistics"`
}

type accountBasicProfileResp struct {
	Logged flexBool `json:"logged"`
	User   struct {
		Username             string     `json:"username"`
		RealName             string     `json:"real_name"`
		CompareForRealStatus *flexInt64 `json:"compare_for_real_status"`
		Season               struct {
			Top   flexString `json:"top"`
			Score *flexInt64 `json:"score"`
			Dan   string     `json:"dan"`
		} `json:"season"`
	} `json:"user"`
	Level struct {
		Name     string     `json:"name"`
		ExpCur   *flexInt64 `json:"exp_cur"`
		ExpMax   *flexInt64 `json:"exp_max"`
		ExpTotal *flexInt64 `json:"exp_total"`
	} `json:"level"`
}

// FetchResearcherStats reads the authenticated hunter's VulBox season ranking,
// confirmation rate, report count, level progress and monthly bounty summary.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("vulbox: researcher stats: %w", platform.ErrNoWebLogin)
	}
	if err := c.ensureSession(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("vulbox: researcher stats: %w", err)
	}

	var home homeUserInfoResp
	homeErr := c.getJSON(ctx, "/web/home/user-info", nil, &home)
	var basic accountBasicProfileResp
	basicErr := c.getJSON(ctx, "/web/account/basic-info", nil, &basic)

	if homeErr != nil && basicErr != nil {
		return platform.ResearcherStats{}, fmt.Errorf("vulbox: researcher stats: %w", homeErr)
	}
	if (homeErr != nil || !home.Logged.Bool()) && (basicErr != nil || !basic.Logged.Bool()) {
		return platform.ResearcherStats{}, fmt.Errorf("vulbox: researcher stats: %w", ErrSessionExpired)
	}

	username := strings.TrimSpace(home.User.Username)
	if username == "" {
		username = strings.TrimSpace(basic.User.Username)
	}

	out := platform.ResearcherStats{
		Username:   username,
		ProfileURL: strings.TrimSuffix(c.user.String(), "/") + "/",
	}

	if homeErr == nil && home.Logged.Bool() {
		rankText := strings.TrimSpace(string(home.Statistics.Ranking))
		if rankText != "" {
			out.RankLabel = rankText
			if n, err := strconv.Atoi(rankText); err == nil && n > 0 {
				out.Rank = &n
			}
		}
		if home.Statistics.SeasonScore != nil {
			n := int(home.Statistics.SeasonScore.Int64())
			out.SeasonScore = &n
		}
		if home.Statistics.BugCount != nil {
			n := int(home.Statistics.BugCount.Int64())
			out.ReportsCount = &n
		}
		if rate, ok := parsePercentRate(string(home.Statistics.BugConfirmRate)); ok {
			out.AcceptanceRate = &rate
		}
		mb := strings.TrimSpace(string(home.Statistics.MonthBounty))
		if mb != "" && mb != "-" && mb != "--" {
			out.MonthBounty = mb
		}
	}

	if basicErr == nil && basic.Logged.Bool() {
		if out.RankLabel == "" {
			if top := strings.TrimSpace(string(basic.User.Season.Top)); top != "" {
				out.RankLabel = top
				if n, err := strconv.Atoi(top); err == nil && n > 0 {
					out.Rank = &n
				}
			}
		}
		if out.SeasonScore == nil && basic.User.Season.Score != nil {
			n := int(basic.User.Season.Score.Int64())
			out.SeasonScore = &n
		}
		if dan := strings.TrimSpace(basic.User.Season.Dan); dan != "" {
			out.SeasonTier = dan
		}
		if name := strings.TrimSpace(basic.Level.Name); name != "" {
			out.LevelName = name
		}
		if basic.Level.ExpTotal != nil {
			n := int(basic.Level.ExpTotal.Int64())
			out.LevelExp = &n
		}
		if basic.Level.ExpCur != nil {
			n := int(basic.Level.ExpCur.Int64())
			out.LevelCur = &n
		}
		if basic.Level.ExpMax != nil && basic.Level.ExpMax.Int64() > 0 {
			n := int(basic.Level.ExpMax.Int64())
			out.LevelMax = &n
		}
		if (basic.User.CompareForRealStatus != nil && basic.User.CompareForRealStatus.Int64() == 2) || strings.TrimSpace(basic.User.RealName) != "" {
			v := true
			out.Verified = &v
		} else if basic.User.CompareForRealStatus != nil {
			v := false
			out.Verified = &v
		}
	}

	return out, nil
}

func parsePercentRate(s string) (float64, bool) {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "%"))
	if s == "" || s == "-" || s == "--" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
