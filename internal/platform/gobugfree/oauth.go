package gobugfree

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type oauthGrant struct {
	Access       string    `json:"access"`
	Refresh      string    `json:"refresh"`
	AccessUntil  time.Time `json:"access_until"`
	RefreshUntil time.Time `json:"refresh_until"`
	Issuer       string    `json:"issuer"`
	Audience     string    `json:"audience"`
}

func (c *Client) restoreOAuth() error {
	if c.oauth == nil {
		return nil
	}
	data, err := c.oauth.Read()
	if err != nil {
		return errors.New("gobugfree: encrypted session unavailable")
	}
	if data == "" {
		return nil
	}
	var g oauthGrant
	if json.Unmarshal([]byte(data), &g) != nil || g.Issuer != c.id.String() || g.Audience != c.base.String() || strings.TrimSpace(g.Refresh) == "" {
		return errors.New("gobugfree: invalid saved session")
	}
	if !g.RefreshUntil.IsZero() && !g.RefreshUntil.After(c.now()) {
		return c.oauth.Save("")
	}
	c.setGrant(g)
	if !g.RefreshUntil.IsZero() {
		c.cred.ExpiresAt(g.RefreshUntil)
	}
	return nil
}

func (c *Client) saveOAuth() error {
	if c.oauth == nil {
		return nil
	}
	g := c.grant()
	if g.Refresh == "" {
		return c.oauth.Save("")
	}
	g.Issuer, g.Audience = c.id.String(), c.base.String()
	b, err := json.Marshal(g)
	if err != nil {
		return errors.New("gobugfree: invalid session expiry")
	}
	if err := c.oauth.Save(string(b)); err != nil {
		return errors.New("gobugfree: unable to save encrypted session")
	}
	return nil
}

func (c *Client) grant() oauthGrant {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return oauthGrant{Access: c.accessToken, Refresh: c.refreshToken, AccessUntil: c.accessUntil, RefreshUntil: c.refreshUntil}
}
func (c *Client) setGrant(g oauthGrant) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.accessToken, c.refreshToken = strings.TrimSpace(g.Access), strings.TrimSpace(g.Refresh)
	c.accessUntil, c.refreshUntil = g.AccessUntil, g.RefreshUntil
}
func (c *Client) setResponse(tr tokenResponse) {
	old := c.grant()
	expiry := func(token string, ttl int) time.Time {
		if exp := parseJWTExpiry(token); exp != nil {
			return *exp
		}
		if ttl > 0 && ttl <= 10*365*86400 {
			return c.now().Add(time.Duration(ttl) * time.Second).UTC()
		}
		return time.Time{}
	}
	g := oauthGrant{Access: tr.AccessToken, Refresh: tr.RefreshToken, AccessUntil: expiry(tr.AccessToken, tr.ExpiresIn), RefreshUntil: expiry(tr.RefreshToken, tr.RefreshExpiresIn)}
	if old.Refresh == g.Refresh && g.RefreshUntil.IsZero() {
		g.RefreshUntil = old.RefreshUntil
	}
	c.setGrant(g)
}

func (g oauthGrant) due(now time.Time) bool {
	cutoff := now.Add(30 * time.Second)
	return g.Refresh != "" && (g.Access == "" || !g.AccessUntil.IsZero() && !g.AccessUntil.After(cutoff) || !g.RefreshUntil.IsZero() && !g.RefreshUntil.After(cutoff))
}
