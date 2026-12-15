package cyberbay

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

const (
	bountyTypePrivate        = 5
	bountyTypePrivateAcademy = 7
	bountyTypePublic         = 10
	bountyTypeVDP            = 15
	bountyTypeAcademy        = 20
)

type amountJSON struct {
	Low      flexFloat `json:"low"`
	Medium   flexFloat `json:"medium"`
	High     flexFloat `json:"high"`
	Critical flexFloat `json:"critical"`
}

type corporateJSON struct {
	CorporateID string `json:"corporateId"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Website     string `json:"website"`
	WebsiteMain string `json:"websiteMain"`
	URL         string `json:"url"`
}

type criteriaEnrollJSON struct {
	Certificates bool `json:"certificates"`
}

type reportSummaryJSON struct {
	HunterCount        flexInt   `json:"hunterCount"`
	ReportCount        flexInt   `json:"reportCount"`
	PaidBounty         flexFloat `json:"paidBounty"`
	ActiveSessionCount flexInt   `json:"activeSessionCount"`
	DurationHoursTotal flexFloat `json:"durationHoursTotal"`
	ResolvedProportion flexFloat `json:"resolvedProportion"`
	UnreadReportCount  flexInt   `json:"unreadReportCount"`
}

type bountyListResp struct {
	Hits               []json.RawMessage `json:"hits"`
	Limit              flexInt           `json:"limit"`
	Offset             flexInt           `json:"offset"`
	Total              flexInt           `json:"total"`
	TotalHits          flexInt           `json:"totalHits"`
	EstimatedTotalHits flexInt           `json:"estimatedTotalHits"`
}

type bountyHitJSON struct {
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
	InvitedAt8601    string             `json:"invitedAt8601"`
	InvitedAt        string             `json:"invitedAt"`
	SitesCount       flexInt            `json:"sitesCount"`
	TotalVerified    flexInt            `json:"totalVerified"`
	CVECount         flexInt            `json:"cveCount"`
	Enrolled         bool               `json:"enrolled"`
	Entry            string             `json:"entry"`
	CriteriaEnroll   criteriaEnrollJSON `json:"criteriaEnroll"`
	Corporate        corporateJSON      `json:"corporate"`
	Report           *reportSummaryJSON `json:"report"`
}

// ListPrograms implements platform.Platform.
// It paginates /bountyservice/bounty with limit=15 (limit=50 returns 400
// ARGUMENT_INVALID) across both the general feed and types=invited. Any failed
// page returns the programs read so far with Complete=false and the error.
func (c *Client) ListPrograms(ctx context.Context) (platform.Listing, error) {
	var out platform.Listing
	auth := c.authenticated()
	if auth {
		if err := c.ensureSession(ctx); err != nil {
			return out, err
		}
	}

	var progs []platform.Program
	idxByHandle := map[string]int{}

	appendHits := func(items []rawBountyHit, fromInvited bool) {
		for _, item := range items {
			p, ok := c.toProgram(item.hit, item.raw, fromInvited)
			if !ok {
				continue
			}
			c.recordHitMeta(item.hit)
			if idx, exists := idxByHandle[p.Handle]; exists {
				if fromInvited {
					progs[idx].Private = true
				}
				continue
			}
			idxByHandle[p.Handle] = len(progs)
			progs = append(progs, p)
		}
	}

	generalHits, err := c.fetchBountyFeed(ctx, false)
	appendHits(generalHits, false)
	if err != nil {
		out.Programs = progs
		return out, err
	}

	if auth {
		invitedHits, ierr := c.fetchBountyFeed(ctx, true)
		appendHits(invitedHits, true)
		if ierr != nil {
			out.Programs = progs
			return out, ierr
		}
	}

	out.Programs = progs
	out.Complete = true
	c.log.Info("cyberbay: listed programs", "total", len(out.Programs))
	return out, nil
}

type rawBountyHit struct {
	hit bountyHitJSON
	raw json.RawMessage
}

func (c *Client) fetchBountyFeed(ctx context.Context, invited bool) ([]rawBountyHit, error) {
	var all []rawBountyHit
	offset := 0
	for pageNo := 1; ; pageNo++ {
		if pageNo > maxPages {
			return all, fmt.Errorf("cyberbay: bounty listing exceeded %d pages", maxPages)
		}
		path := fmt.Sprintf("/bountyservice/bounty?limit=%d&offset=%d&sortBy=suggested&bookmark=0&enrolled=0&notEnrolled=0&technologies=", pageLimit, offset)
		if invited {
			path += "&types=invited"
		}
		var page bountyListResp
		if err := c.getJSON(ctx, path, &page); err != nil {
			return all, fmt.Errorf("cyberbay: bounty listing offset %d: %w", offset, err)
		}
		if len(page.Hits) == 0 {
			break
		}
		for i, raw := range page.Hits {
			var hit bountyHitJSON
			if err := json.Unmarshal(raw, &hit); err != nil {
				return all, fmt.Errorf("cyberbay: decode bounty hit at offset %d index %d: %w", offset, i, err)
			}
			all = append(all, rawBountyHit{hit: hit, raw: raw})
		}
		offset += len(page.Hits)
		total := firstNonZeroInt(page.Total.Int(), page.TotalHits.Int(), page.EstimatedTotalHits.Int())
		if total > 0 {
			if offset >= total {
				break
			}
		} else if len(page.Hits) < pageLimit {
			break
		}
	}
	return all, nil
}

func (c *Client) toProgram(hit bountyHitJSON, raw json.RawMessage, fromInvited bool) (platform.Program, bool) {
	id := strings.TrimSpace(hit.BountyID)
	if id == "" {
		return platform.Program{}, false
	}

	corpName := strings.TrimSpace(hit.Corporate.Name)
	desc := strings.TrimSpace(hit.Description)
	var name string
	if corpName != "" && desc != "" && !strings.EqualFold(corpName, desc) {
		name = corpName + " \u2014 " + desc
	} else {
		name = firstNonEmpty(desc, corpName, "CyberBay #"+id)
	}

	bountyType := hit.Type.Int()
	private := bountyType == bountyTypePrivate || bountyType == bountyTypePrivateAcademy || fromInvited
	currency := strings.ToUpper(strings.TrimSpace(hit.Currency))
	minReward, maxReward := rewardRangeFromAmount(hit.Amount, hit.Ceiling.Float64())
	offersBounty := maxReward > 0 && bountyType != bountyTypeVDP

	p := platform.Program{
		Handle:         id,
		PlatformID:     id,
		Name:           name,
		URL:            strings.TrimSuffix(c.web.String(), "/") + "/bounty/detail/" + url.PathEscape(id),
		Private:        private,
		State:          mapProgramState(hit.Status),
		OffersBounty:   offersBounty,
		Currency:       currency,
		StartedAt:      parseTime(firstNonEmpty(hit.PublicOpenAt8601, hit.OpeningFrom8601)),
		ScopeChangedAt: parseTime(hit.UpdatedAt8601),
		Requirements:   buildRequirements(hit.Enrolled, hit.Entry, hit.CriteriaEnroll.Certificates),
		Raw:            raw,
	}
	if offersBounty {
		if minReward > 0 {
			v := minReward
			p.BountyMin = &v
		}
		if maxReward > 0 {
			v := maxReward
			p.BountyMax = &v
		}
	}
	return p, true
}

func (c *Client) recordHitMeta(hit bountyHitJSON) {
	id := strings.TrimSpace(hit.BountyID)
	if id == "" {
		return
	}
	c.setMeta(id, func(m *bountyMeta) {
		m.Description = strings.TrimSpace(hit.Description)
		m.Type = hit.Type.Int()
		m.Status = strings.TrimSpace(hit.Status)
		m.Currency = strings.ToUpper(strings.TrimSpace(hit.Currency))
		m.Amount = hit.Amount
		m.Ceiling = hit.Ceiling.Float64()
		m.PublicOpenAt8601 = strings.TrimSpace(hit.PublicOpenAt8601)
		m.OpeningFrom8601 = strings.TrimSpace(hit.OpeningFrom8601)
		m.OpeningTo8601 = strings.TrimSpace(hit.OpeningTo8601)
		m.UpdatedAt8601 = strings.TrimSpace(hit.UpdatedAt8601)
		m.SitesCount = hit.SitesCount.Int()
		m.Enrolled = hit.Enrolled
		m.Entry = strings.TrimSpace(hit.Entry)
		m.CriteriaEnroll = hit.CriteriaEnroll
		m.Corporate = hit.Corporate
		if hit.Report != nil {
			m.HasReport = true
			m.Report = *hit.Report
		}
	})
}

func mapProgramState(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "ACTIVE", "OPEN", "":
		return platform.StateOpen
	case "PAUSED", "SUSPENDED":
		return platform.StatePaused
	case "CLOSED", "ENDED", "EXPIRED", "INACTIVE", "COMPLETED":
		return platform.StateClosed
	default:
		return platform.StateOpen
	}
}

func rewardRangeFromAmount(amt amountJSON, ceiling float64) (minReward, maxReward float64) {
	vals := []float64{
		amt.Low.Float64(),
		amt.Medium.Float64(),
		amt.High.Float64(),
		amt.Critical.Float64(),
	}
	for _, v := range vals {
		if v <= 0 {
			continue
		}
		if minReward == 0 || v < minReward {
			minReward = v
		}
		if v > maxReward {
			maxReward = v
		}
	}
	if maxReward == 0 && ceiling > 0 {
		maxReward = ceiling
		minReward = ceiling
	}
	return minReward, maxReward
}

func buildRequirements(enrolled bool, entry string, certificates bool) *platform.Requirements {
	e := enrolled
	return &platform.Requirements{
		Terms:         true,
		TermsAccepted: &e,
		Cleared:       certificates,
		Application:   strings.TrimSpace(entry) != "AUTO_ACCEPT" && !enrolled,
	}
}

func firstNonZeroInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
