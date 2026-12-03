package yeswehack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var (
	_ platform.InviteLister   = (*Client)(nil)
	_ platform.InviteAccepter = (*Client)(nil)
)

const invitesFresh = 10 * time.Minute

type flexID string

func (f *flexID) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*f = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexID(strings.TrimSpace(s))
		return nil
	}
	*f = flexID(strings.TrimSpace(string(b)))
	return nil
}

type ywhInviteProgram struct {
	Slug         string `json:"slug"`
	Title        string `json:"title"`
	Public       bool   `json:"public"`
	Disabled     bool   `json:"disabled"`
	Archived     bool   `json:"archived"`
	Demo         bool   `json:"demo"`
	BusinessUnit struct {
		Slug string `json:"slug"`
	} `json:"business_unit"`
	Bounty          bool    `json:"bounty"`
	BountyRewardMin float64 `json:"bounty_reward_min"`
	BountyRewardMax float64 `json:"bounty_reward_max"`
}

type ywhInvite struct {
	ID          flexID            `json:"id"`
	Type        string            `json:"type"`
	Role        string            `json:"role"`
	Status      string            `json:"status"`
	SentAt      string            `json:"sent_at"`
	CreatedAt   string            `json:"created_at"`
	BountyValue *float64          `json:"bounty_value"`
	Program     *ywhInviteProgram `json:"program"`
}

func (c *Client) pendingInvites(ctx context.Context) ([]ywhInvite, error) {
	if !c.authenticated() {
		return nil, platform.ErrNoWebLogin
	}
	var out []ywhInvite
	seen := map[string]bool{}
	for page := 1; page <= maxPages; page++ {
		var resp struct {
			Items      []ywhInvite `json:"items"`
			Pagination struct {
				NbPages int `json:"nb_pages"`
			} `json:"pagination"`
		}
		if err := c.getJSON(ctx, fmt.Sprintf("%s/user/invitations?page=%d", c.base, page), &resp); err != nil {
			return nil, fmt.Errorf("yeswehack: invitations page %d: %w", page, err)
		}
		for _, inv := range resp.Items {
			if inv.Type != "program_hunter" || inv.Program == nil {
				continue
			}
			// Ignore explicitly non-pending items if the API mixes statuses.
			if inv.Status != "" && !strings.EqualFold(inv.Status, "pending") {
				continue
			}
			slug := strings.TrimSpace(inv.Program.Slug)
			if slug == "" || strings.ContainsAny(slug, "/?#") || seen[slug] {
				continue
			}
			if inv.Program.Demo || slug == "dojo" || inv.Program.BusinessUnit.Slug == "dojo-by-yes-we-hack" {
				continue
			}
			inv.Program.Slug = slug
			seen[slug] = true
			out = append(out, inv)
		}
		if len(resp.Items) == 0 || page >= resp.Pagination.NbPages {
			break
		}
	}

	c.invitesMu.Lock()
	c.invites = out
	c.invitesAt = c.now()
	c.invitesMu.Unlock()
	return out, nil
}

func (c *Client) invitePrograms(ctx context.Context) ([]platform.Program, error) {
	invites, err := c.pendingInvites(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]platform.Program, 0, len(invites))
	for _, inv := range invites {
		ip := inv.Program
		offersBounty := ip.Bounty || (inv.BountyValue != nil && *inv.BountyValue > 0)
		p := platform.Program{
			Handle:       ip.Slug,
			Name:         firstNonEmpty(strings.TrimSpace(ip.Title), ip.Slug),
			URL:          webURL + ip.Slug,
			Private:      true,
			State:        platform.StateOpen,
			OffersBounty: offersBounty,
		}
		if ip.Disabled || ip.Archived {
			p.State = platform.StateClosed
		}
		if offersBounty {
			p.Currency = "EUR"
			lo, hi := ip.BountyRewardMin, ip.BountyRewardMax
			if hi <= 0 && inv.BountyValue != nil && *inv.BountyValue > 0 {
				hi = *inv.BountyValue
			}
			if hi > 0 {
				p.BountyMax = &hi
				if lo > 0 && lo <= hi {
					p.BountyMin = &lo
				}
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// ListInvites implements platform.InviteLister using /user/invitations.
func (c *Client) ListInvites(ctx context.Context) ([]platform.Invite, error) {
	if !c.authenticated() {
		return nil, platform.ErrNoWebLogin
	}
	c.invitesMu.Lock()
	invites, at := c.invites, c.invitesAt
	c.invitesMu.Unlock()
	if at.IsZero() || c.now().Sub(at) > invitesFresh {
		var err error
		if invites, err = c.pendingInvites(ctx); err != nil {
			return nil, err
		}
	}
	out := make([]platform.Invite, 0, len(invites))
	for _, inv := range invites {
		out = append(out, platform.Invite{
			Handle:    inv.Program.Slug,
			InvitedAt: parseInviteTime(inv.SentAt, inv.CreatedAt),
		})
	}
	return out, nil
}

// AcceptInvite implements platform.InviteAccepter via POST /user/invitations/{id}/accept.
func (c *Client) AcceptInvite(ctx context.Context, handle string) error {
	if !c.authenticated() {
		return platform.ErrNoWebLogin
	}
	target := strings.TrimSpace(handle)
	id := c.cachedInviteID(target)
	if id == "" {
		invites, err := c.pendingInvites(ctx)
		if err != nil {
			return fmt.Errorf("yeswehack: accept invite %s: %w", target, err)
		}
		for _, inv := range invites {
			if inv.Program != nil && inv.Program.Slug == target {
				id = string(inv.ID)
				break
			}
		}
	}
	if id == "" {
		return fmt.Errorf("yeswehack: no pending invitation for %q", target)
	}

	u := fmt.Sprintf("%s/user/invitations/%s/accept", c.base, url.PathEscape(id))
	if err := c.postAuthedJSON(ctx, u, nil, nil); err != nil {
		return fmt.Errorf("yeswehack: accept invite %s: %w", target, err)
	}

	c.invitesMu.Lock()
	c.invitesAt = time.Time{}
	filtered := c.invites[:0]
	for _, inv := range c.invites {
		if inv.Program != nil && inv.Program.Slug != target {
			filtered = append(filtered, inv)
		}
	}
	c.invites = filtered
	c.invitesMu.Unlock()
	return nil
}

func (c *Client) cachedInviteID(handle string) string {
	c.invitesMu.Lock()
	defer c.invitesMu.Unlock()
	if c.invitesAt.IsZero() || c.now().Sub(c.invitesAt) > invitesFresh {
		return ""
	}
	for _, inv := range c.invites {
		if inv.Program != nil && inv.Program.Slug == handle {
			return string(inv.ID)
		}
	}
	return ""
}

func parseInviteTime(vals ...string) time.Time {
	for _, s := range vals {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}
