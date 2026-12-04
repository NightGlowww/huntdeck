package inspectiv

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

type researcherProfileResp struct {
	UUID             string            `json:"uuid"`
	UserName         string            `json:"user_name"`
	UserType         string            `json:"user_type"`
	FollowedPrograms []json.RawMessage `json:"followed_programs"`
	AssignedPrograms []json.RawMessage `json:"assigned_programs"`
}

// FetchResearcherStats reads the signed-in researcher's username and program
// assignments from GET /accounts/profile/.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("inspectiv: researcher stats: %w", platform.ErrNoWebLogin)
	}
	if err := c.ensureSession(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("inspectiv: researcher stats: %w", err)
	}
	var prof researcherProfileResp
	if err := c.getJSON(ctx, "/accounts/profile/", &prof); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("inspectiv: researcher stats: %w", err)
	}
	followed := len(prof.FollowedPrograms)
	assigned := len(prof.AssignedPrograms)
	return platform.ResearcherStats{
		Username:         strings.TrimSpace(prof.UserName),
		ProfileURL:       strings.TrimSuffix(c.web.String(), "/"),
		FollowedPrograms: &followed,
		AssignedPrograms: &assigned,
	}, nil
}
