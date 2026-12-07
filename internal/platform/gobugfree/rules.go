package gobugfree

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mdpsec/huntdeck/internal/httpclient"
	"github.com/mdpsec/huntdeck/internal/platform"
)

// AcceptTerms implements platform.TermsAccepter.
// It confirms the engagement's rules of engagement on GObugfree via
// POST /engagements/{orgSlug}/{slug}/rules/accept, using JSON when a Bearer
// access token is present and falling back to (or starting with) the HTML
// CSRF form when cookie-only or when JSON POST is rejected.
func (c *Client) AcceptTerms(ctx context.Context, handle string) error {
	if !c.authenticated() {
		return platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
	}
	orgSlug, slug, err := c.resolveOrgSlug(platform.Program{Handle: handle})
	if err != nil {
		return fmt.Errorf("gobugfree: accept terms: %w", err)
	}

	engPath := "/engagements/" + url.PathEscape(orgSlug) + "/" + url.PathEscape(slug)
	acceptPath := engPath + "/rules/accept"

	if c.currentAccessToken() != "" {
		var resp json.RawMessage
		err := c.postJSON(ctx, acceptPath, nil, &resp)
		if err == nil {
			return nil
		}
		if !isJSONRulesFallbackStatus(err) {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}
	}

	return c.acceptTermsHTML(ctx, handle, engPath, acceptPath)
}

func isJSONRulesFallbackStatus(err error) bool {
	var ae *apiError
	if !errors.As(err, &ae) {
		return false
	}
	switch ae.Status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusMethodNotAllowed,
		http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

func (c *Client) acceptTermsHTML(ctx context.Context, handle, engPath, defaultAcceptPath string) error {
	renewed := false
	for {
		body, err := c.getHTML(ctx, engPath)
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}

		formAction, csrfToken, hasForm, alreadyAccepted, err := parseRulesAcceptForm(body)
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}
		if !hasForm {
			if alreadyAccepted {
				return nil
			}
			return fmt.Errorf("gobugfree: accept terms %s: rules acceptance form not found", handle)
		}
		if csrfToken == "" {
			return fmt.Errorf("gobugfree: accept terms %s: missing csrf_token in rules form", handle)
		}

		postPath := resolveRulesAcceptPath(formAction, defaultAcceptPath)
		form := url.Values{"csrf_token": {csrfToken}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+postPath, strings.NewReader(form.Encode()))
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "text/html,application/json")
		if tok := c.currentAccessToken(); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}

		res, err := c.action.Do(ctx, req)
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}

		if isRulesFormAuthFailure(res) {
			if !renewed {
				renewed = true
				if rerr := c.renewSession(ctx); rerr != nil {
					return fmt.Errorf("gobugfree: accept terms %s: %w", handle, rerr)
				}
				continue
			}
			if !c.canBrowserLogin() {
				c.cred.Refused("GObugfree session expired or invalid: set a fresh GBF_TOKEN", true)
			}
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, ErrSessionExpired)
		}

		if (res.StatusCode >= 200 && res.StatusCode < 300) ||
			res.StatusCode == http.StatusFound || res.StatusCode == http.StatusSeeOther {
			c.cred.Accepted()
			return nil
		}
		return fmt.Errorf("gobugfree: accept terms %s: %w", handle, decodeStatusError(res))
	}
}

func resolveRulesAcceptPath(action, fallback string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return fallback
	}
	u, err := url.Parse(action)
	if err != nil || u.Path == "" {
		return fallback
	}
	if !strings.HasPrefix(u.Path, "/") {
		return fallback
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery
	}
	return u.Path
}

func isRulesFormAuthFailure(res *httpclient.Response) bool {
	if res.StatusCode == http.StatusUnauthorized {
		return true
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		loc := strings.ToLower(strings.TrimSpace(res.Header.Get("Location")))
		return strings.Contains(loc, "openid-connect") ||
			strings.Contains(loc, "/auth/") ||
			strings.Contains(loc, "id.gobugfree.com") ||
			strings.Contains(loc, "/login")
	}
	return isHTMLAuthFailure(res)
}
