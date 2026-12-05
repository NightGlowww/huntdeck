package gobugfree

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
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

// FetchResearcherStats reads the authenticated researcher's handle, display name,
// public profile reputation, and verification status from /settings,
// /researchers/{handle}, and /verification.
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

	return out, nil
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
