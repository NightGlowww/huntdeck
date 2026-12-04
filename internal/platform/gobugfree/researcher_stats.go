package gobugfree

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

// FetchResearcherStats reads the authenticated researcher's handle, display name
// and public profile availability from GET /settings.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("gobugfree: researcher stats: %w", platform.ErrNoWebLogin)
	}
	if err := c.ensureSession(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("gobugfree: researcher stats: %w", err)
	}
	var info settingsResp
	if err := c.getJSON(ctx, "/settings", &info); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("gobugfree: researcher stats: %w", err)
	}
	handle := strings.TrimSpace(info.Handle)
	profileURL := ""
	if handle != "" && info.IsPublic {
		profileURL = strings.TrimSuffix(c.base.String(), "/") + "/hackers/" + url.PathEscape(handle)
	}
	return platform.ResearcherStats{
		Username:    handle,
		DisplayName: strings.TrimSpace(info.DisplayName),
		Country:     strings.TrimSpace(info.Country),
		ProfileURL:  profileURL,
	}, nil
}
