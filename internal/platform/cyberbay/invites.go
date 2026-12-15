package cyberbay

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// ListInvites implements platform.InviteLister.
// It queries types=invited and returns invitations where !hit.Enrolled.
func (c *Client) ListInvites(ctx context.Context) ([]platform.Invite, error) {
	if !c.authenticated() {
		return nil, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return nil, fmt.Errorf("cyberbay: list invites: %w", err)
	}

	items, err := c.fetchBountyFeed(ctx, true)
	if err != nil {
		return nil, fmt.Errorf("cyberbay: list invites: %w", err)
	}

	var invites []platform.Invite
	seen := map[string]bool{}
	for _, item := range items {
		id := strings.TrimSpace(item.hit.BountyID)
		if id == "" {
			continue
		}
		c.recordHitMeta(item.hit)
		if item.hit.Enrolled || seen[id] {
			continue
		}
		seen[id] = true
		inv := platform.Invite{Handle: id}
		if t := parseTime(firstNonEmpty(item.hit.InvitedAt8601, item.hit.InvitedAt)); t != nil {
			inv.InvitedAt = *t
		}
		invites = append(invites, inv)
	}
	return invites, nil
}

// AcceptInvite implements platform.InviteAccepter.
func (c *Client) AcceptInvite(ctx context.Context, handle string) error {
	return c.participate(ctx, handle, "accept invite")
}

// AcceptTerms implements platform.TermsAccepter.
func (c *Client) AcceptTerms(ctx context.Context, handle string) error {
	return c.participate(ctx, handle, "accept terms")
}

func (c *Client) participate(ctx context.Context, handle, action string) error {
	if !c.authenticated() {
		return platform.ErrNoWebLogin
	}
	handle = strings.TrimSpace(handle)
	if handle == "" {
		return fmt.Errorf("cyberbay: %s: empty handle", action)
	}
	if err := c.ensureSession(ctx); err != nil {
		return fmt.Errorf("cyberbay: %s %s: %w", action, handle, err)
	}

	path := "/bountyservice/bounty/" + url.PathEscape(handle) + "/participate"
	if err := c.postJSON(ctx, path, map[string]any{}, nil); err != nil {
		return fmt.Errorf("cyberbay: %s %s: %w", action, handle, err)
	}

	c.setMeta(handle, func(m *bountyMeta) {
		m.Enrolled = true
	})
	return nil
}
