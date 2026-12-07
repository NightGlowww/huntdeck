package gobugfree

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.ResearcherStatsFetcher = (*Client)(nil)

type publicResearcherResp struct {
	Reputation        *int   `json:"reputation"`
	Tier              string `json:"tier"`
	VerificationLevel string `json:"verificationLevel"`
	Country           string `json:"country"`
}

// SetCapHandles stores candidate engagement handles used to inspect the
// caller's pending-report budget via GET /engagements/{org}/{slug}/submit.
func (c *Client) SetCapHandles(handles []string) {
	seen := make(map[string]struct{}, len(handles))
	cleaned := make([]string, 0, len(handles))
	for _, h := range handles {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		cleaned = append(cleaned, h)
	}
	c.stateMu.Lock()
	c.capHandles = cleaned
	c.stateMu.Unlock()
}

func (c *Client) effectiveCapHandles() []string {
	c.stateMu.RLock()
	out := append([]string(nil), c.capHandles...)
	c.stateMu.RUnlock()
	return out
}

// FetchResearcherStats reads the authenticated researcher's handle, display name,
// public profile reputation/tier, verification status, and pending-report budget
// from /settings, /researchers/{handle}, /verification, and report/submit routes.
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
	out := platform.ResearcherStats{
		Username:    handle,
		DisplayName: strings.TrimSpace(info.DisplayName),
		Country:     strings.TrimSpace(info.Country),
		ProfileURL:  profileURL,
	}

	if handle != "" && ctx.Err() == nil {
		var prof publicResearcherResp
		if err := c.getJSON(ctx, "/researchers/"+url.PathEscape(handle), &prof); err == nil {
			if out.Country == "" && strings.TrimSpace(prof.Country) != "" {
				out.Country = strings.TrimSpace(prof.Country)
			}
			if prof.Reputation != nil {
				out.AllTime.Reputation = prof.Reputation
			}
			if t := formatTierLabel(prof.Tier); t != "" {
				out.SeasonTier = t
			}
			if v := parseVerificationLevel(prof.VerificationLevel); v != nil {
				out.Verified = v
			}
		}
	}

	if out.Verified == nil && ctx.Err() == nil {
		var raw json.RawMessage
		if err := c.getJSON(ctx, "/verification", &raw); err == nil {
			if v := parseVerificationEndpoint(raw); v != nil {
				out.Verified = v
			}
		}
	}

	if ctx.Err() == nil {
		c.fetchPendingBudget(ctx, &out)
	}

	return out, nil
}

func (c *Client) fetchPendingBudget(ctx context.Context, out *platform.ResearcherStats) {
	apply := func(raw json.RawMessage) bool {
		limit, rem, unlimited, tier, acc := parsePendingBudget(raw)
		if out.SeasonTier == "" && tier != "" {
			out.SeasonTier = formatTierLabel(tier)
		}
		if out.AcceptanceRate == nil && acc != nil {
			out.AcceptanceRate = acc
		}
		if unlimited {
			return true
		}
		if limit != nil && *limit > 0 {
			out.OpenLimit = limit
			if rem != nil {
				r := min(*limit, max(0, *rem))
				out.RemainingReports = &r
				atCap := r <= 0
				out.AtCap = &atCap
			}
			return true
		}
		return false
	}

	if body, err := c.getHTMLNoRefuse(ctx, "/reports"); err == nil {
		limit, rem, unlimited := parsePendingBudgetHTML(body)
		if unlimited {
			return
		}
		if limit != nil && *limit > 0 {
			out.OpenLimit = limit
			if rem != nil {
				r := min(*limit, max(0, *rem))
				out.RemainingReports = &r
				atCap := r <= 0
				out.AtCap = &atCap
			}
			return
		}
	}

	var reportsRaw json.RawMessage
	if err := c.getJSON(ctx, "/reports?size=1&page=1", &reportsRaw); err == nil {
		if apply(reportsRaw) {
			return
		}
	}

	handles := c.effectiveCapHandles()
	if len(handles) == 0 && ctx.Err() == nil {
		var page engagementListJSON
		if err := c.getJSON(ctx, "/engagements?page=1", &page); err == nil {
			for _, rawItem := range page.Items {
				var item engagementItemJSON
				if json.Unmarshal(rawItem, &item) != nil || item.Hidden {
					continue
				}
				orgSlug := strings.TrimSpace(item.OrgSlug)
				slug := strings.TrimSpace(item.Slug)
				if orgSlug == "" || slug == "" {
					continue
				}
				handles = append(handles, makeHandle(orgSlug, slug))
				if len(handles) >= 3 {
					break
				}
			}
		}
	}

	tried := 0
	for _, h := range handles {
		if ctx.Err() != nil || tried >= 5 {
			break
		}
		orgSlug, slug, err := c.resolveOrgSlug(platform.Program{Handle: h})
		if err != nil {
			continue
		}
		tried++
		path := "/engagements/" + url.PathEscape(orgSlug) + "/" + url.PathEscape(slug) + "/submit"
		var subRaw json.RawMessage
		if err := c.getJSON(ctx, path, &subRaw); err != nil {
			continue
		}
		if apply(subRaw) {
			return
		}
	}
}

func parsePendingBudget(raw json.RawMessage) (limit, remaining *int, unlimited bool, tier string, accuracy *float64) {
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil || len(root) == 0 {
		return nil, nil, false, "", nil
	}

	extractMeta := func(obj map[string]json.RawMessage) {
		if tier == "" {
			for _, k := range []string{"tier", "researcherTier"} {
				if s, ok := decodeRawString(obj[k]); ok && strings.TrimSpace(s) != "" {
					tier = strings.TrimSpace(s)
					break
				}
			}
		}
		if accuracy == nil {
			for _, k := range []string{"recentAccuracy", "recent_accuracy", "accuracy"} {
				r, ok := obj[k]
				if !ok || len(r) == 0 {
					continue
				}
				if f, ok := decodeRawFloat(r); ok && f >= 0 && f <= 100 {
					accuracy = &f
					break
				}
				var sub map[string]json.RawMessage
				if json.Unmarshal(r, &sub) == nil {
					for _, ak := range []string{"rate", "percent", "percentage", "accuracy"} {
						if f, ok := decodeRawFloat(sub[ak]); ok && f >= 0 && f <= 100 {
							accuracy = &f
							break
						}
					}
				}
			}
		}
	}

	extractMeta(root)

	extractBudgetObj := func(obj map[string]json.RawMessage) (lPtr, rPtr *int, isUnlim bool) {
		extractMeta(obj)
		for _, k := range []string{"unlimited", "isUnlimited", "is_unlimited"} {
			if b, ok := decodeRawBool(obj[k]); ok && b {
				return nil, nil, true
			}
		}
		var lim int
		var hasLim bool
		for _, k := range []string{"limit", "max", "cap", "total", "slots", "maxSlots", "max_slots"} {
			if n, ok := decodeRawInt(obj[k]); ok && n > 0 {
				lim = n
				hasLim = true
				break
			}
		}
		if !hasLim {
			return nil, nil, false
		}
		var remVal int
		var hasRem bool
		for _, k := range []string{"remaining", "left", "available", "slotsRemaining", "slots_remaining"} {
			if n, ok := decodeRawInt(obj[k]); ok && n >= 0 {
				remVal = n
				hasRem = true
				break
			}
		}
		if !hasRem {
			for _, k := range []string{"used", "active", "pending", "current", "slotsUsed", "slots_used"} {
				if used, ok := decodeRawInt(obj[k]); ok && used >= 0 {
					remVal = max(0, lim-used)
					hasRem = true
					break
				}
			}
		}
		if !hasRem {
			remVal = lim
		}
		remVal = min(lim, max(0, remVal))
		return &lim, &remVal, false
	}

	var scan func(obj map[string]json.RawMessage, depth int) bool
	scan = func(obj map[string]json.RawMessage, depth int) bool {
		if depth > 3 || len(obj) == 0 {
			return false
		}
		extractMeta(obj)
		if l, r, unlim := extractBudgetObj(obj); unlim {
			unlimited = true
			return true
		} else if l != nil {
			limit, remaining = l, r
			return true
		}
		for _, subRaw := range obj {
			if len(subRaw) == 0 || subRaw[0] != '{' {
				continue
			}
			var sub map[string]json.RawMessage
			if json.Unmarshal(subRaw, &sub) != nil || len(sub) == 0 {
				continue
			}
			if scan(sub, depth+1) {
				return true
			}
		}
		return false
	}

	scan(root, 0)
	return limit, remaining, unlimited, tier, accuracy
}

var (
	htmlTagRE         = regexp.MustCompile(`<[^>]+>`)
	budgetSlotsUsedRE = regexp.MustCompile(`(?i)(\d+)\s+of\s+(\d+)\s+slots?\s+used`)
)

func formatTierLabel(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if s[0] >= 'a' && s[0] <= 'z' && strings.ToLower(s) == s {
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

func parsePendingBudgetHTML(body []byte) (limit, remaining *int, unlimited bool) {
	txt := htmlTagRE.ReplaceAllString(string(body), " ")
	txt = strings.ReplaceAll(txt, "&nbsp;", " ")
	txt = strings.Join(strings.Fields(txt), " ")
	if txt == "" {
		return nil, nil, false
	}
	if m := budgetSlotsUsedRE.FindStringSubmatch(txt); len(m) == 3 {
		used, errUsed := strconv.Atoi(m[1])
		lim, errLim := strconv.Atoi(m[2])
		if errUsed == nil && errLim == nil && lim > 0 {
			rem := min(lim, max(0, lim-used))
			return &lim, &rem, false
		}
	}
	low := strings.ToLower(txt)
	if idx := strings.Index(low, "pending-report budget"); idx != -1 {
		end := min(len(low), idx+len("pending-report budget")+120)
		if strings.Contains(low[idx:end], "unlimited") {
			return nil, nil, true
		}
	}
	return nil, nil, false
}

func decodeRawInt(raw json.RawMessage) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, true
	}
	return 0, false
}

func decodeRawFloat(raw json.RawMessage) (float64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err == nil {
		return f, true
	}
	return 0, false
}

func parseVerificationLevel(s string) *bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return nil
	}
	switch s {
	case "identity", "id", "id_verified", "identity_verified", "kyc", "verified", "background", "background_check", "background_checked", "enhanced", "full":
		v := true
		return &v
	case "none", "unverified", "email", "basic":
		v := false
		return &v
	}
	if !strings.Contains(s, "unverified") && !strings.Contains(s, "none") {
		if strings.Contains(s, "identity") || strings.Contains(s, "kyc") || strings.Contains(s, "background") || strings.Contains(s, "verified") {
			v := true
			return &v
		}
	}
	return nil
}

func parseAttemptStatus(s string) *bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "approved", "verified", "succeeded", "completed":
		v := true
		return &v
	}
	return nil
}

func parseVerificationEndpoint(raw json.RawMessage) *bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return nil
	}
	if v := parseVerificationObject(obj, false); v != nil {
		return v
	}
	for _, key := range []string{"verification", "data", "latestAttempt", "attempt"} {
		subRaw, ok := obj[key]
		if !ok {
			continue
		}
		var sub map[string]json.RawMessage
		if err := json.Unmarshal(subRaw, &sub); err == nil && len(sub) > 0 {
			isAttempt := key == "latestAttempt" || key == "attempt"
			if v := parseVerificationObject(sub, isAttempt); v != nil {
				return v
			}
		}
	}
	return nil
}

func parseVerificationObject(obj map[string]json.RawMessage, isAttempt bool) *bool {
	for _, k := range []string{"verified", "identityVerified", "backgroundChecked", "isVerified"} {
		if b, ok := decodeRawBool(obj[k]); ok {
			return &b
		}
	}
	for _, k := range []string{"verificationLevel", "level", "currentLevel"} {
		if s, ok := decodeRawString(obj[k]); ok {
			if v := parseVerificationLevel(s); v != nil {
				return v
			}
		}
	}
	for _, k := range []string{"status", "state"} {
		if s, ok := decodeRawString(obj[k]); ok {
			if isAttempt {
				if v := parseAttemptStatus(s); v != nil {
					return v
				}
			}
			if v := parseVerificationLevel(s); v != nil {
				return v
			}
			if v := parseAttemptStatus(s); v != nil {
				return v
			}
		}
	}
	return nil
}

func decodeRawBool(raw json.RawMessage) (bool, bool) {
	if len(raw) == 0 {
		return false, false
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, true
	}
	return false, false
}

func decodeRawString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	return "", false
}
