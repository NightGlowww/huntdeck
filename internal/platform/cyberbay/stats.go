package cyberbay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

const statsBatch = 25

// FetchProgramStats implements platform.StatsFetcher.
// It uses cached listing metadata when populated (calling ListPrograms if the
// cache is empty, and GET /bountyservice/bounty/{handle}?page=1&limit=1 for
// any uncached handle) and maps report counts, paid bounties, rewards,
// requirements, and profile fields.
func (c *Client) FetchProgramStats(ctx context.Context, handles []string, save platform.StatsSaver) error {
	if c.authenticated() {
		if err := c.ensureSession(ctx); err != nil {
			return fmt.Errorf("cyberbay: program stats: %w", err)
		}
	}

	if len(handles) > 0 && c.metaCount() == 0 {
		if _, err := c.ListPrograms(ctx); err != nil {
			if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
				return fmt.Errorf("cyberbay: program stats: %w", err)
			}
		}
	}

	for start := 0; start < len(handles); start += statsBatch {
		batch := handles[start:min(start+statsBatch, len(handles))]
		out := make(map[string]platform.ProgramStats, len(batch))
		for _, h := range batch {
			m, ok := c.getMeta(h)
			if !ok {
				if _, _, err := c.fetchBountyDetail(ctx, h, 1); err != nil {
					if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
						return fmt.Errorf("cyberbay: program stats for %s: %w", h, err)
					}
					var ae *apiError
					if errors.Is(err, errNotFound) || (errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusForbidden)) {
						continue
					}
					continue
				}
				m, ok = c.getMeta(h)
			}
			if !ok {
				continue
			}
			if s, has := convertProgramStats(m); has {
				out[h] = s
			}
		}
		if err := save(batch, out); err != nil {
			return err
		}
	}
	return nil
}

func convertProgramStats(m bountyMeta) (platform.ProgramStats, bool) {
	rewards := buildRewardRows(m.Amount, m.Type)
	s := platform.ProgramStats{
		Currency:     strings.ToUpper(strings.TrimSpace(m.Currency)),
		Rewards:      rewards,
		Requirements: buildRequirements(m.Enrolled, m.Entry, m.CriteriaEnroll.Certificates),
		Facts:        buildFacts(m.Type, rewards, firstNonEmpty(m.PublicOpenAt8601, m.OpeningFrom8601)),
		Profile: platform.ProgramProfile{
			Website:      strings.TrimSpace(firstNonEmpty(m.Corporate.WebsiteMain, m.Corporate.Website, m.Corporate.URL)),
			Introduction: buildProfileIntro(m.Corporate.Description, m.Description),
		},
	}

	if m.HasReport {
		hunters := m.Report.HunterCount.Int()
		reports := m.Report.ReportCount.Int()
		paid := m.Report.PaidBounty.Float64()
		s.Hunters = &hunters
		s.TotalReports = &reports
		s.BountiesPaid = &paid
	}

	hasData := s.Hunters != nil ||
		s.TotalReports != nil ||
		s.BountiesPaid != nil ||
		len(s.Rewards) > 0 ||
		s.Facts != nil ||
		(s.Requirements != nil && (s.Requirements.Cleared || s.Requirements.Application || s.Requirements.Terms)) ||
		s.Profile.Website != "" ||
		s.Profile.Introduction != ""
	return s, hasData
}

func buildProfileIntro(corpDesc, bountyDesc string) string {
	corpDesc = strings.TrimSpace(corpDesc)
	bountyDesc = strings.TrimSpace(bountyDesc)
	if corpDesc != "" && bountyDesc != "" && !strings.EqualFold(corpDesc, bountyDesc) {
		return corpDesc + "\n\n" + bountyDesc
	}
	return firstNonEmpty(corpDesc, bountyDesc)
}
