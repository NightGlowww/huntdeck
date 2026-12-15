package cyberbay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
)

type siteJSON struct {
	SiteID     string `json:"siteId"`
	Site       string `json:"site"`
	RootDomain string `json:"rootDomain"`
	Type       string `json:"type"`
	Verified   bool   `json:"verified"`
	InScope    *bool  `json:"inScope"`
}

type paginationJSON struct {
	Page       flexInt `json:"page"`
	Limit      flexInt `json:"limit"`
	Total      flexInt `json:"total"`
	TotalPages flexInt `json:"totalPages"`
}

type bountyDetailJSON struct {
	BountyID         string             `json:"bountyId"`
	Description      string             `json:"description"`
	Type             flexInt            `json:"type"`
	Status           string             `json:"status"`
	Currency         string             `json:"currency"`
	Amount           amountJSON         `json:"amount"`
	Ceiling          flexFloat          `json:"ceiling"`
	PublicOpenAt8601 string             `json:"publicOpenAt8601"`
	OpeningFrom8601  string             `json:"openingFrom8601"`
	OpeningTo8601    string             `json:"openingTo8601"`
	UpdatedAt8601    string             `json:"updatedAt8601"`
	SitesCount       flexInt            `json:"sitesCount"`
	TotalVerified    flexInt            `json:"totalVerified"`
	TotalSites       flexInt            `json:"totalSites"`
	Enrolled         bool               `json:"enrolled"`
	Entry            string             `json:"entry"`
	CriteriaEnroll   criteriaEnrollJSON `json:"criteriaEnroll"`
	Corporate        corporateJSON      `json:"corporate"`
	Report           *reportSummaryJSON `json:"report"`
	Sites            []siteJSON         `json:"sites"`
	Pagination       *paginationJSON    `json:"pagination"`
}

// FetchScope implements platform.Platform.
func (c *Client) FetchScope(ctx context.Context, p platform.Program) ([]platform.ScopeEntry, error) {
	entries, _, err := c.FetchScopeDetail(ctx, p)
	return entries, err
}

// FetchScopeDetail implements platform.ScopeDetailFetcher.
func (c *Client) FetchScopeDetail(ctx context.Context, p platform.Program) ([]platform.ScopeEntry, platform.ScopeDetail, error) {
	if c.authenticated() {
		if err := c.ensureSession(ctx); err != nil {
			return nil, platform.ScopeDetail{}, err
		}
	}

	bountyID := firstNonEmpty(p.PlatformID, p.Handle)
	if bountyID == "" {
		return nil, platform.ScopeDetail{}, fmt.Errorf("cyberbay: missing bounty ID for %q", p.Handle)
	}

	detail, sites, err := c.fetchBountyDetail(ctx, bountyID, scopePageLimit)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
			return nil, platform.ScopeDetail{}, fmt.Errorf("cyberbay: bounty %s access forbidden: %w", p.Handle, platform.ErrScopeUnavailable)
		}
		return nil, platform.ScopeDetail{}, err
	}

	instruction, err := c.fetchBountyInstruction(ctx, bountyID)
	if err != nil {
		return nil, platform.ScopeDetail{}, err
	}

	scopeDetail := buildScopeDetail(detail, instruction)
	if !detail.Enrolled && len(sites) == 0 {
		return nil, scopeDetail, fmt.Errorf("cyberbay: bounty %s requires enrollment: %w", p.Handle, platform.ErrScopeUnavailable)
	}

	_, maxReward := rewardRangeFromAmount(detail.Amount, detail.Ceiling.Float64())
	offersBounty := detail.Type.Int() != bountyTypeVDP && (len(scopeDetail.Rewards) > 0 || maxReward > 0)
	entries := convertScopeEntries(sites, offersBounty)
	return entries, scopeDetail, nil
}

func (c *Client) fetchBountyDetail(ctx context.Context, bountyID string, limit int) (bountyDetailJSON, []siteJSON, error) {
	if limit <= 0 {
		limit = scopePageLimit
	}
	basePath := "/bountyservice/bounty/" + url.PathEscape(bountyID)
	var first bountyDetailJSON
	if err := c.getJSON(ctx, fmt.Sprintf("%s?page=1&limit=%d", basePath, limit), &first); err != nil {
		return bountyDetailJSON{}, nil, fmt.Errorf("cyberbay: bounty %s detail: %w", bountyID, err)
	}

	allSites := append([]siteJSON(nil), first.Sites...)
	if first.Pagination != nil && first.Pagination.TotalPages.Int() > 1 && limit > 1 {
		for page := 2; page <= first.Pagination.TotalPages.Int() && page <= maxPages; page++ {
			var next bountyDetailJSON
			if err := c.getJSON(ctx, fmt.Sprintf("%s?page=%d&limit=%d", basePath, page, limit), &next); err != nil {
				return bountyDetailJSON{}, nil, fmt.Errorf("cyberbay: bounty %s detail page %d: %w", bountyID, page, err)
			}
			allSites = append(allSites, next.Sites...)
		}
	}

	c.recordDetailMeta(bountyID, first)
	return first, allSites, nil
}

func (c *Client) recordDetailMeta(bountyID string, d bountyDetailJSON) {
	id := firstNonEmpty(d.BountyID, bountyID)
	c.setMeta(id, func(m *bountyMeta) {
		if d.Description != "" {
			m.Description = strings.TrimSpace(d.Description)
		}
		if d.Type.Int() != 0 {
			m.Type = d.Type.Int()
		}
		if d.Status != "" {
			m.Status = strings.TrimSpace(d.Status)
		}
		if d.Currency != "" {
			m.Currency = strings.ToUpper(strings.TrimSpace(d.Currency))
		}
		if d.Amount != (amountJSON{}) {
			m.Amount = d.Amount
		}
		if d.Ceiling.Float64() > 0 {
			m.Ceiling = d.Ceiling.Float64()
		}
		if d.PublicOpenAt8601 != "" {
			m.PublicOpenAt8601 = strings.TrimSpace(d.PublicOpenAt8601)
		}
		if d.OpeningFrom8601 != "" {
			m.OpeningFrom8601 = strings.TrimSpace(d.OpeningFrom8601)
		}
		if d.OpeningTo8601 != "" {
			m.OpeningTo8601 = strings.TrimSpace(d.OpeningTo8601)
		}
		if d.UpdatedAt8601 != "" {
			m.UpdatedAt8601 = strings.TrimSpace(d.UpdatedAt8601)
		}
		if d.SitesCount.Int() > 0 {
			m.SitesCount = d.SitesCount.Int()
		}
		m.Enrolled = d.Enrolled
		if d.Entry != "" {
			m.Entry = strings.TrimSpace(d.Entry)
		}
		m.CriteriaEnroll = d.CriteriaEnroll
		if d.Corporate.Name != "" || d.Corporate.Description != "" || d.Corporate.WebsiteMain != "" || d.Corporate.Website != "" || d.Corporate.URL != "" {
			m.Corporate = d.Corporate
		}
		if d.Report != nil {
			m.HasReport = true
			m.Report = *d.Report
		}
	})
}

func (c *Client) fetchBountyInstruction(ctx context.Context, bountyID string) (string, error) {
	path := "/bountyservice/bounty/" + url.PathEscape(bountyID) + "/instruction"
	var raw json.RawMessage
	if err := c.getJSON(ctx, path, &raw); err != nil {
		if errors.Is(err, ErrSessionExpired) || ctx.Err() != nil {
			return "", err
		}
		if errors.Is(err, errNotFound) {
			return "", nil
		}
		var ae *apiError
		if errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusForbidden) {
			return "", nil
		}
		return "", err
	}
	return parseInstructionText(raw), nil
}

func parseInstructionText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(trimmed, &obj) != nil {
		return ""
	}
	for _, k := range []string{"instruction", "content", "description", "markdown", "text", "body", "rules"} {
		if sub, ok := obj[k]; ok {
			if t := parseInstructionText(sub); t != "" {
				return t
			}
		}
	}
	for _, k := range []string{"data", "result"} {
		if sub, ok := obj[k]; ok {
			if t := parseInstructionText(sub); t != "" {
				return t
			}
		}
	}
	var parts []string
	for _, pair := range []struct {
		key     string
		heading string
	}{
		{"inScope", "### In Scope"},
		{"outOfScope", "### Out of Scope"},
		{"note", "### Notes"},
		{"notes", "### Notes"},
	} {
		if sub, ok := obj[pair.key]; ok {
			if t := parseInstructionText(sub); t != "" {
				parts = append(parts, pair.heading+"\n\n"+t)
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func buildScopeDetail(d bountyDetailJSON, instruction string) platform.ScopeDetail {
	bountyType := d.Type.Int()
	rewards := buildRewardRows(d.Amount, bountyType)
	var state string
	if strings.TrimSpace(d.Status) != "" {
		state = mapProgramState(d.Status)
	}
	return platform.ScopeDetail{
		Policy:       buildPolicy(d.Corporate.Description, d.Description, d.OpeningFrom8601, d.OpeningTo8601, instruction),
		Rewards:      rewards,
		Requirements: buildRequirements(d.Enrolled, d.Entry, d.CriteriaEnroll.Certificates),
		Facts:        buildFacts(bountyType, rewards, firstNonEmpty(d.PublicOpenAt8601, d.OpeningFrom8601)),
		State:        state,
	}
}

func buildPolicy(corpDesc, bountyDesc, openFrom, openTo, instruction string) string {
	var parts []string
	add := func(heading, body string) {
		body = strings.TrimSpace(body)
		if body == "" {
			return
		}
		if heading != "" {
			parts = append(parts, heading+"\n\n"+body)
			return
		}
		parts = append(parts, body)
	}

	corpDesc = strings.TrimSpace(corpDesc)
	bountyDesc = strings.TrimSpace(bountyDesc)
	if corpDesc != "" {
		add("", corpDesc)
	}
	if bountyDesc != "" && !strings.EqualFold(corpDesc, bountyDesc) {
		add("", bountyDesc)
	}

	openFrom = strings.TrimSpace(openFrom)
	openTo = strings.TrimSpace(openTo)
	switch {
	case openFrom != "" && openTo != "":
		add("## Testing Window", openFrom+" \u2013 "+openTo)
	case openFrom != "":
		add("## Testing Window", "From "+openFrom)
	case openTo != "":
		add("## Testing Window", "Until "+openTo)
	}

	add("## Instructions", instruction)
	return strings.Join(parts, "\n\n")
}

func buildRewardRows(amt amountJSON, bountyType int) []platform.RewardRow {
	if bountyType == bountyTypeVDP {
		return nil
	}
	row := platform.RewardRow{Scope: "Default"}
	hasAny := false
	if v := amt.Low.Float64(); v > 0 {
		row.Low = platform.RewardRange{Max: v}
		hasAny = true
	}
	if v := amt.Medium.Float64(); v > 0 {
		row.Medium = platform.RewardRange{Max: v}
		hasAny = true
	}
	if v := amt.High.Float64(); v > 0 {
		row.High = platform.RewardRange{Max: v}
		hasAny = true
	}
	if v := amt.Critical.Float64(); v > 0 {
		row.Critical = platform.RewardRange{Max: v}
		hasAny = true
	}
	if !hasAny {
		return nil
	}
	return []platform.RewardRow{row}
}

func buildFacts(bountyType int, rewards []platform.RewardRow, startedAt string) *platform.Facts {
	var f platform.Facts
	has := false
	if bountyType == bountyTypeVDP {
		no := false
		f.OffersBounty = &no
		has = true
	} else if len(rewards) > 0 {
		yes := true
		f.OffersBounty = &yes
		has = true
	}
	if st := parseTime(startedAt); st != nil {
		f.StartedAt = st
		has = true
	}
	if !has {
		return nil
	}
	return &f
}

func convertScopeEntries(sites []siteJSON, offersBounty bool) []platform.ScopeEntry {
	entries := make([]platform.ScopeEntry, 0, len(sites))
	seen := make(map[string]bool, len(sites))

	add := func(e platform.ScopeEntry) {
		key := fmt.Sprintf("%t|%s|%s", e.InScope, e.AssetType, strings.ToLower(strings.TrimSpace(e.Identifier)))
		if e.Identifier == "" || seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, e)
	}

	for _, s := range sites {
		ident := firstNonEmpty(s.Site, s.RootDomain)
		if ident == "" {
			continue
		}
		inScope := true
		if s.InScope != nil {
			inScope = *s.InScope
		}
		assetType := normalizeAssetType(s.Type, ident)
		eligible := inScope && offersBounty
		platType := strings.TrimSpace(s.Type)

		targets := scope.Targets(assetType, ident)
		if len(targets) > 0 {
			for i, t := range targets {
				entryType := t.Kind
				if assetType == scope.AssetAPI && (t.Kind == scope.KindDomain || t.Kind == scope.KindURL) {
					entryType = scope.AssetAPI
				}
				pid := strings.TrimSpace(s.SiteID)
				if i > 0 && pid != "" {
					pid = fmt.Sprintf("%s#%d", pid, i+1)
				}
				add(platform.ScopeEntry{
					PlatformID:        pid,
					InScope:           inScope,
					AssetType:         entryType,
					PlatformAssetType: platType,
					Identifier:        t.Value,
					BountyEligible:    eligible,
				})
			}
			continue
		}

		add(platform.ScopeEntry{
			PlatformID:        strings.TrimSpace(s.SiteID),
			InScope:           inScope,
			AssetType:         assetType,
			PlatformAssetType: platType,
			Identifier:        ident,
			BountyEligible:    eligible,
		})
	}
	return entries
}

func normalizeAssetType(kind, ident string) string {
	low := strings.ToLower(strings.TrimSpace(kind))
	switch low {
	case "api":
		return scope.AssetAPI
	case "android", "apk":
		return scope.AssetAndroid
	case "ios", "ipa":
		return scope.AssetIOS
	case "mobile":
		lowIdent := strings.ToLower(ident)
		switch {
		case strings.Contains(lowIdent, "apple.com") || strings.Contains(lowIdent, "ios"):
			return scope.AssetIOS
		case strings.Contains(lowIdent, "play.google") || strings.Contains(lowIdent, "android"):
			return scope.AssetAndroid
		case scope.WebType(ident) != scope.AssetOther:
			return scope.WebType(ident)
		default:
			return scope.AssetOther
		}
	case "wildcard":
		return scope.AssetWildcard
	case "domain":
		if strings.Contains(ident, "*") {
			return scope.AssetWildcard
		}
		return scope.AssetDomain
	case "ip", "cidr", "ip_range", "network":
		if _, err := netip.ParsePrefix(ident); err == nil {
			return scope.AssetCIDR
		}
		if _, err := netip.ParseAddr(ident); err == nil {
			return scope.AssetIP
		}
		return scope.AssetIP
	case "source_code", "source", "code", "repository", "github":
		return scope.AssetSourceCode
	case "windows":
		return scope.AssetWindows
	case "executable", "desktop", "client", "binary":
		return scope.AssetExecutable
	case "hardware", "iot":
		return scope.AssetHardware
	case "smart_contract", "blockchain", "web3":
		return scope.AssetSmartContract
	case "ai", "ai_model", "llm":
		return scope.AssetAIModel
	case "other":
		return scope.AssetOther
	case "web", "website", "webapp", "url", "":
		if _, err := netip.ParsePrefix(ident); err == nil {
			return scope.AssetCIDR
		}
		if _, err := netip.ParseAddr(ident); err == nil {
			return scope.AssetIP
		}
		return scope.WebType(ident)
	default:
		if _, err := netip.ParsePrefix(ident); err == nil {
			return scope.AssetCIDR
		}
		if _, err := netip.ParseAddr(ident); err == nil {
			return scope.AssetIP
		}
		return scope.WebType(ident)
	}
}
