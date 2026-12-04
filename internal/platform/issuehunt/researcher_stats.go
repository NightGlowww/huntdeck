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
	if isUUID(rawUnique) && dname != "" {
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
	return platform.ResearcherStats{
		Username:    uname,
		DisplayName: dname,
		Country:     country,
		ProfileURL:  profileURL,
	}, nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
	}
	return true
}
