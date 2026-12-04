package intigriti

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

// FetchResearcherStats reads the researcher's own reputation, rank and identity
// verification status from /api/user/user via the website session.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.loggedIn() {
		return platform.ResearcherStats{}, fmt.Errorf("intigriti: researcher stats: %w", platform.ErrNoWebLogin)
	}
	a, err := c.MyAccount(ctx)
	if err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("intigriti: researcher stats: %w", err)
	}
	rep := a.Reputation
	rank := a.Rank
	verified := a.Verified()
	sanction := a.SanctionCleared
	completed := a.ProfileCompleted

	var rankPtr *int
	if rank > 0 {
		rankPtr = &rank
	}
	name := strings.TrimSpace(a.UserName)
	profileURL := ""
	if name != "" && c.web != nil && c.web.app != nil {
		profileURL = c.web.app.String() + "/profile/" + url.PathEscape(name)
	}
	return platform.ResearcherStats{
		Username:         name,
		ProfileURL:       profileURL,
		Country:          strings.TrimSpace(a.Country),
		Rank:             rankPtr,
		Verified:         &verified,
		SanctionCleared:  &sanction,
		ProfileCompleted: &completed,
		AllTime: platform.ResearcherWindowStats{
			Reputation: &rep,
			Rank:       rankPtr,
		},
	}, nil
}
