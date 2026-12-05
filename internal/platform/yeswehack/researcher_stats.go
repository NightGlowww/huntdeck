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

type ywhWallet struct {
	KYC       json.RawMessage `json:"kyc"`
	KYCStatus json.RawMessage `json:"kyc_status"`
	KYCLevel  string          `json:"kyc_level"`
}

type ywhUserProfile struct {
	Username         string          `json:"username"`
	FullName         string          `json:"fullname"`
	Points           *int            `json:"points"`
	Rank             *int            `json:"rank"`
	Impact           *float64        `json:"impact"`
	KYCVerified      *bool           `json:"kyc_verified"`
	IdentityVerified *bool           `json:"identity_verified"`
	KYCStatus        json.RawMessage `json:"kyc_status"`
	KYCLevel         string          `json:"kyc_level"`
	KYC              json.RawMessage `json:"kyc"`
	Wallet           *ywhWallet      `json:"wallet"`
	Verified         *bool           `json:"verified"`
	ReportsCount     *int            `json:"reports_count"`
	NbReports        *int            `json:"nb_reports"`
	Country          string          `json:"country"`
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
			if u.IdentityVerified == nil {
				u.IdentityVerified = hunter.IdentityVerified
			}
			if len(u.KYCStatus) == 0 {
				u.KYCStatus = hunter.KYCStatus
			}
			if u.KYCLevel == "" {
				u.KYCLevel = hunter.KYCLevel
			}
			if len(u.KYC) == 0 {
				u.KYC = hunter.KYC
			}
			if u.Wallet == nil {
				u.Wallet = hunter.Wallet
			}
			if u.Verified == nil {
				u.Verified = hunter.Verified
			}
			if u.Country == "" {
				u.Country = hunter.Country
			}
		}
	}

	verifiedPtr := resolveYWHVerified(u)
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

func resolveYWHVerified(u ywhUserProfile) *bool {
	if u.KYCVerified != nil {
		v := *u.KYCVerified
		return &v
	}
	if u.IdentityVerified != nil {
		v := *u.IdentityVerified
		return &v
	}
	if v := parseYWHKYCRaw(u.KYCStatus); v != nil {
		return v
	}
	if v := parseYWHKYCStatus(u.KYCLevel); v != nil {
		return v
	}
	if v := parseYWHKYCRaw(u.KYC); v != nil {
		return v
	}
	if u.Wallet != nil {
		if v := parseYWHKYCRaw(u.Wallet.KYCStatus); v != nil {
			return v
		}
		if v := parseYWHKYCStatus(u.Wallet.KYCLevel); v != nil {
			return v
		}
		if v := parseYWHKYCRaw(u.Wallet.KYC); v != nil {
			return v
		}
	}
	if u.Verified != nil {
		v := *u.Verified
		return &v
	}
	return nil
}

func parseYWHKYCStatus(s string) *bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "v", "verified", "validated", "approved", "regular", "ok", "valid", "completed", "complete", "yes", "true":
		v := true
		return &v
	case "u", "unverified", "none", "light", "pending", "refused", "rejected", "out_of_date", "no", "false":
		v := false
		return &v
	}
	return nil
}

func parseYWHKYCRaw(raw json.RawMessage) *bool {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return nil
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return &b
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		return parseYWHKYCStatus(str)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil && len(obj) > 0 {
		for _, k := range []string{"verified", "validated", "approved", "kyc_verified"} {
			if sub, ok := obj[k]; ok {
				var vb bool
				if err := json.Unmarshal(sub, &vb); err == nil {
					return &vb
				}
			}
		}
		for _, k := range []string{"status", "kyc_status", "level", "kyc_level"} {
			if sub, ok := obj[k]; ok {
				if v := parseYWHKYCRaw(sub); v != nil {
					return v
				}
			}
		}
	}
	return nil
}
