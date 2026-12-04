package yeswehack

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

type ywhUserProfile struct {
	Username     string   `json:"username"`
	FullName     string   `json:"fullname"`
	Points       *int     `json:"points"`
	Rank         *int     `json:"rank"`
	Impact       *float64 `json:"impact"`
	KYCVerified  *bool    `json:"kyc_verified"`
	KYCStatus    string   `json:"kyc_status"`
	Verified     *bool    `json:"verified"`
	ReportsCount *int     `json:"reports_count"`
	NbReports    *int     `json:"nb_reports"`
	Country      string   `json:"country"`
}

func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("yeswehack: researcher stats: %w", platform.ErrNoWebLogin)
	}
	var raw json.RawMessage
	if err := c.getJSON(ctx, c.base.String()+"/user", &raw); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("yeswehack: researcher stats: %w", err)
	}
	var u ywhUserProfile
	if err := json.Unmarshal(raw, &u); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("yeswehack: researcher stats: decode user: %w", err)
	}
	if u.Username != "" && u.Points == nil && u.Rank == nil && u.Impact == nil {
		var hunter ywhUserProfile
		if err := c.getJSON(ctx, c.base.String()+"/hunters/"+url.PathEscape(u.Username), &hunter); err == nil {
			if hunter.Points != nil {
				u.Points = hunter.Points
			}
			if hunter.Rank != nil {
				u.Rank = hunter.Rank
			}
			if hunter.Impact != nil {
				u.Impact = hunter.Impact
			}
			if u.ReportsCount == nil {
				u.ReportsCount = hunter.ReportsCount
			}
			if u.NbReports == nil {
				u.NbReports = hunter.NbReports
			}
			if u.KYCVerified == nil {
				u.KYCVerified = hunter.KYCVerified
			}
			if u.KYCStatus == "" {
				u.KYCStatus = hunter.KYCStatus
			}
			if u.Verified == nil {
				u.Verified = hunter.Verified
			}
			if u.Country == "" {
				u.Country = hunter.Country
			}
		}
	}

	var verifiedPtr *bool
	switch {
	case u.KYCVerified != nil:
		v := *u.KYCVerified
		verifiedPtr = &v
	case u.KYCStatus != "":
		v := strings.EqualFold(u.KYCStatus, "verified") || strings.EqualFold(u.KYCStatus, "validated") || strings.EqualFold(u.KYCStatus, "approved")
		verifiedPtr = &v
	case u.Verified != nil:
		v := *u.Verified
		verifiedPtr = &v
	}
	reportsCount := u.ReportsCount
	if reportsCount == nil {
		reportsCount = u.NbReports
	}
	name := strings.TrimSpace(u.Username)
	profileURL := ""
	if name != "" {
		profileURL = "https://yeswehack.com/hunters/" + url.PathEscape(name)
	}
	var rankPtr *int
	if u.Rank != nil && *u.Rank > 0 {
		r := *u.Rank
		rankPtr = &r
	}
	return platform.ResearcherStats{
		Username:     name,
		DisplayName:  strings.TrimSpace(u.FullName),
		ProfileURL:   profileURL,
		Country:      strings.TrimSpace(u.Country),
		Points:       u.Points,
		Rank:         rankPtr,
		Impact:       u.Impact,
		Verified:     verifiedPtr,
		ReportsCount: reportsCount,
	}, nil
}
