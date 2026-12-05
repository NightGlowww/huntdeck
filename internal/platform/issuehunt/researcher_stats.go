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
	rawUnique := strings.TrimSpace(res.Data.UniqueName)
	dname := strings.TrimSpace(res.Data.DisplayName)
	urlSlug := rawUnique
	if urlSlug == "" {
		urlSlug = dname
	}
	uname := urlSlug
	if platform.IsUUID(rawUnique) && dname != "" {
		uname = ""
	}
	var country string
	if res.Data.Country != nil {
		country = strings.TrimSpace(*res.Data.Country)
	}
	profileURL := ""
	if urlSlug != "" {
		profileURL = "https://issuehunt.io/" + url.PathEscape(urlSlug)
	}
	out := platform.ResearcherStats{
		Username:    uname,
		DisplayName: dname,
		Country:     country,
		ProfileURL:  profileURL,
	}
	if urlSlug != "" && ctx.Err() == nil {
		var pub struct {
			Data struct {
				Points         *int `json:"points"`
				SubmittedCount *int `json:"submittedCount"`
			} `json:"data"`
		}
		if err := c.getJSON(ctx, "/users/"+url.PathEscape(urlSlug), &pub); err == nil {
			out.Points = pub.Data.Points
			out.ReportsCount = pub.Data.SubmittedCount
		}
	}
	return out, nil
}
