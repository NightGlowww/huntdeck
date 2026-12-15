package cyberbay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

type accountProfileResp struct {
	UserID      string `json:"userid"`
	UserIDAlt   string `json:"userId"`
	Username    string `json:"username"`
	Handle      string `json:"handle"`
	Alias       string `json:"alias"`
	DisplayName string `json:"displayName"`
	Name        string `json:"name"`
	FirstName   string `json:"firstName"`
	LastName    string `json:"lastName"`
	Country     string `json:"country"`
	Nationality string `json:"nationality"`
	ProfileURL  string `json:"profileUrl"`
}

type kycStatusResp struct {
	Status    string `json:"status"`
	KYCStatus string `json:"kycStatus"`
	Verified  *bool  `json:"verified"`
}

type hunterSummaryResp struct {
	ReportCount  *flexInt  `json:"reportCount"`
	ReportsCount *flexInt  `json:"reportsCount"`
	TotalReports *flexInt  `json:"totalReports"`
	Point        flexFloat `json:"point"`
	Points       flexFloat `json:"points"`
	Reputation   flexFloat `json:"reputation"`
}

type leaderboardEntryJSON struct {
	UserID      string    `json:"userid"`
	UserIDAlt   string    `json:"userId"`
	ID          string    `json:"id"`
	HunterID    string    `json:"hunterId"`
	Username    string    `json:"username"`
	DisplayName string    `json:"displayName"`
	Point       flexFloat `json:"point"`
	Points      flexFloat `json:"points"`
	Score       flexFloat `json:"score"`
	Reputation  flexFloat `json:"reputation"`
	Rank        flexInt   `json:"rank"`
	Position    flexInt   `json:"position"`
}

// FetchResearcherStats implements platform.ResearcherStatsFetcher.
func (c *Client) FetchResearcherStats(ctx context.Context) (platform.ResearcherStats, error) {
	if !c.authenticated() {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats: %w", platform.ErrNoWebLogin)
	}
	if err := c.ensureSession(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats: %w", err)
	}

	var info accountInfoResp
	if err := c.getJSON(ctx, "/userservice/account/info", &info); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats: %w", err)
	}
	userID := firstNonEmpty(info.UserID, info.UserIDAlt)
	c.setAccountInfo(userID, info.Email)

	fullName := strings.TrimSpace(strings.TrimSpace(info.FirstName) + " " + strings.TrimSpace(info.LastName))
	out := platform.ResearcherStats{
		DisplayName: fullName,
	}

	if prof, ok, err := c.fetchAccountProfile(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats profile: %w", err)
	} else if ok {
		profFullName := strings.TrimSpace(strings.TrimSpace(prof.FirstName) + " " + strings.TrimSpace(prof.LastName))
		out.Username = firstNonEmpty(prof.Username, prof.Handle, prof.Alias)
		out.DisplayName = firstNonEmpty(prof.DisplayName, prof.Name, profFullName, out.DisplayName)
		out.Country = firstNonEmpty(prof.Country, prof.Nationality)
		out.ProfileURL = strings.TrimSpace(prof.ProfileURL)
	}

	if verified, err := c.fetchKYCVerified(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats kyc: %w", err)
	} else if verified != nil {
		out.Verified = verified
	}

	if summary, ok, err := c.fetchHunterSummary(ctx); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats summary: %w", err)
	} else if ok {
		switch {
		case summary.ReportCount != nil:
			v := summary.ReportCount.Int()
			out.ReportsCount = &v
		case summary.ReportsCount != nil:
			v := summary.ReportsCount.Int()
			out.ReportsCount = &v
		case summary.TotalReports != nil:
			v := summary.TotalReports.Int()
			out.ReportsCount = &v
		}
		if pts := firstPositiveFlex(summary.Reputation, summary.Points, summary.Point); pts > 0 {
			rep := int(math.Round(pts))
			out.AllTime.Reputation = &rep
		}
	}

	if rep, rank, ok, err := c.fetchLeaderboardStanding(ctx, userID, out.Username); err != nil {
		return platform.ResearcherStats{}, fmt.Errorf("cyberbay: researcher stats leaderboard: %w", err)
	} else if ok {
		out.AllTime.Reputation = &rep
		if rank > 0 {
			r := rank
			out.AllTime.Rank = &r
			out.Rank = &r
		}
	}

	return out, nil
}

func (c *Client) fetchAccountProfile(ctx context.Context) (accountProfileResp, bool, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/userservice/account/profile", &raw); err != nil {
		if isOptionalEndpointError(err) {
			return accountProfileResp{}, false, nil
		}
		return accountProfileResp{}, false, err
	}
	var prof accountProfileResp
	if !decodeObjectOrData(raw, &prof) {
		return accountProfileResp{}, false, nil
	}
	return prof, true, nil
}

func (c *Client) fetchKYCVerified(ctx context.Context) (*bool, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/userservice/kyc/status", &raw); err != nil {
		if isOptionalEndpointError(err) {
			return nil, nil
		}
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	var strStatus string
	if json.Unmarshal(trimmed, &strStatus) == nil {
		return parseKYCStatus(strStatus), nil
	}
	var resp kycStatusResp
	if decodeObjectOrData(trimmed, &resp) {
		if resp.Verified != nil {
			v := *resp.Verified
			return &v, nil
		}
		return parseKYCStatus(firstNonEmpty(resp.Status, resp.KYCStatus)), nil
	}
	return nil, nil
}

func parseKYCStatus(s string) *bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "fulfilled", "approved", "verified", "completed":
		v := true
		return &v
	case "unverified", "pending", "rejected", "not_started", "none":
		v := false
		return &v
	default:
		return nil
	}
}

func (c *Client) fetchHunterSummary(ctx context.Context) (hunterSummaryResp, bool, error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/rewardservice/summary/hunter", &raw); err != nil {
		if isOptionalEndpointError(err) {
			return hunterSummaryResp{}, false, nil
		}
		return hunterSummaryResp{}, false, err
	}
	var summary hunterSummaryResp
	if !decodeObjectOrData(raw, &summary) {
		return hunterSummaryResp{}, false, nil
	}
	return summary, true, nil
}

func (c *Client) fetchLeaderboardStanding(ctx context.Context, userID, username string) (rep, rank int, ok bool, err error) {
	var raw json.RawMessage
	if err := c.getJSON(ctx, "/rewardservice/point/leaderboard-hunter", &raw); err != nil {
		if isOptionalEndpointError(err) {
			return 0, 0, false, nil
		}
		return 0, 0, false, err
	}

	entries := decodeLeaderboardEntries(raw)
	for i, e := range entries {
		eid := firstNonEmpty(e.UserID, e.UserIDAlt, e.ID, e.HunterID)
		matched := (userID != "" && eid == userID) ||
			(userID == "" && username != "" && strings.EqualFold(strings.TrimSpace(e.Username), username))
		if !matched {
			continue
		}
		pts := firstPositiveFlex(e.Reputation, e.Points, e.Point, e.Score)
		rep = int(math.Round(pts))
		rank = firstNonZeroInt(e.Rank.Int(), e.Position.Int())
		if rank <= 0 {
			rank = i + 1
		}
		return rep, rank, true, nil
	}
	return 0, 0, false, nil
}

func decodeLeaderboardEntries(raw json.RawMessage) []leaderboardEntryJSON {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var direct []leaderboardEntryJSON
	if json.Unmarshal(trimmed, &direct) == nil {
		return direct
	}
	var wrapped struct {
		Hits        []leaderboardEntryJSON `json:"hits"`
		Data        []leaderboardEntryJSON `json:"data"`
		Items       []leaderboardEntryJSON `json:"items"`
		Leaderboard []leaderboardEntryJSON `json:"leaderboard"`
		Results     []leaderboardEntryJSON `json:"results"`
	}
	if json.Unmarshal(trimmed, &wrapped) == nil {
		switch {
		case len(wrapped.Hits) > 0:
			return wrapped.Hits
		case len(wrapped.Data) > 0:
			return wrapped.Data
		case len(wrapped.Items) > 0:
			return wrapped.Items
		case len(wrapped.Leaderboard) > 0:
			return wrapped.Leaderboard
		case len(wrapped.Results) > 0:
			return wrapped.Results
		}
	}
	return nil
}

func decodeObjectOrData(raw json.RawMessage, into any) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	var envelope struct {
		Data    json.RawMessage `json:"data"`
		Profile json.RawMessage `json:"profile"`
	}
	if json.Unmarshal(trimmed, &envelope) == nil {
		if len(bytes.TrimSpace(envelope.Data)) > 0 && !bytes.Equal(bytes.TrimSpace(envelope.Data), []byte("null")) {
			if json.Unmarshal(envelope.Data, into) == nil {
				return true
			}
		}
		if len(bytes.TrimSpace(envelope.Profile)) > 0 && !bytes.Equal(bytes.TrimSpace(envelope.Profile), []byte("null")) {
			if json.Unmarshal(envelope.Profile, into) == nil {
				return true
			}
		}
	}
	return json.Unmarshal(trimmed, into) == nil
}

func isOptionalEndpointError(err error) bool {
	if errors.Is(err, errNotFound) {
		return true
	}
	var ae *apiError
	return errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusForbidden)
}

func firstPositiveFlex(vals ...flexFloat) float64 {
	for _, v := range vals {
		if f := v.Float64(); f > 0 {
			return f
		}
	}
	return 0
}
