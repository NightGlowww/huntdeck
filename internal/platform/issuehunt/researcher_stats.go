package issuehunt

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

type authenticatedProfileResp struct {
	Data struct {
		ID          string  `json:"id"`
		UniqueName  string  `json:"uniqueName"`
		DisplayName string  `json:"displayName"`
		Country     *string `json:"country"`
	} `json:"data"`
}

// FetchResearcherStats reads the authenticated researcher's handle and profile info.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("issuehunt: researcher stats: %w", platform.ErrNoWebLogin)
	}
	var res authenticatedProfileResp
	if err := c.getJSON(ctx, "/users/authenticated", &res); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("issuehunt: researcher stats: %w", err)
	}
	uname := strings.TrimSpace(res.Data.UniqueName)
	dname := strings.TrimSpace(res.Data.DisplayName)
	if uname == "" {
		uname = dname
	}
	var country string
	if res.Data.Country != nil {
		country = strings.TrimSpace(*res.Data.Country)
	}
	profileURL := ""
	if uname != "" {
		profileURL = "https://issuehunt.io/" + url.PathEscape(uname)
	}
	return platform.ResearcherStats{
		Username:    uname,
		DisplayName: dname,
		Country:     country,
		ProfileURL:  profileURL,
	}, nil
}
