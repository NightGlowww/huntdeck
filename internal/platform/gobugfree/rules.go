package gobugfree

import (
	"bytes"
	"context"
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
// CSRF form when cookie-only or when the JSON endpoint redirects to HTML /
// expects form submission.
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

	var jsonReason string
	if c.currentAccessToken() != "" {
		fallback, reason, err := c.acceptTermsJSON(ctx, handle, acceptPath)
		if err != nil {
			return err
		}
		if !fallback {
			return nil
		}
		jsonReason = reason
	}

	return c.acceptTermsHTML(ctx, handle, engPath, acceptPath, jsonReason)
}

func (c *Client) acceptTermsJSON(ctx context.Context, handle, acceptPath string) (bool, string, error) {
	renewed := false
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+acceptPath, nil)
		if err != nil {
			return false, "", fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}
		c.attachHeaders(req, false)

		res, err := c.action.Do(ctx, req)
		if err != nil {
			return false, "", fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}

		if isRulesFormAuthFailure(res) {
			if !renewed {
				renewed = true
				if rerr := c.renewSession(ctx); rerr != nil {
					return false, "", fmt.Errorf("gobugfree: accept terms %s: %w", handle, rerr)
				}
				continue
			}
			if !c.canBrowserLogin() {
				c.cred.Refused("GObugfree session expired or invalid: set a fresh GBF_TOKEN", true)
			}
			return false, "", fmt.Errorf("gobugfree: accept terms %s: %w", handle, ErrSessionExpired)
		}

		if res.StatusCode == http.StatusFound || res.StatusCode == http.StatusSeeOther {
			c.cred.Accepted()
			return false, "", nil
		}

		if res.StatusCode >= 200 && res.StatusCode < 300 {
			if looksLikeHTMLResponse(res) {
				_, _, _, hasForm, alreadyAccepted, perr := parseRulesAcceptForm(res.Body)
				if perr == nil && !hasForm && alreadyAccepted {
					c.cred.Accepted()
					return false, "", nil
				}
				return true, "HTML response instead of JSON confirmation", nil
			}
			c.cred.Accepted()
			return false, "", nil
		}

		switch res.StatusCode {
		case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound,
			http.StatusMethodNotAllowed, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
			return true, decodeStatusError(res).Error(), nil
		default:
			return false, "", fmt.Errorf("gobugfree: accept terms %s: %w", handle, decodeStatusError(res))
		}
	}
}

func looksLikeHTMLResponse(res *httpclient.Response) bool {
	ct := strings.ToLower(res.Header.Get("Content-Type"))
	trimmed := bytes.TrimSpace(res.Body)
	lowPrefix := bytes.ToLower(trimmed)
	return strings.Contains(ct, "text/html") || bytes.HasPrefix(trimmed, []byte("<!")) || bytes.HasPrefix(lowPrefix, []byte("<html"))
}

func (c *Client) acceptTermsHTML(ctx context.Context, handle, engPath, defaultAcceptPath, jsonReason string) error {
	renewed := false
	for {
		body, err := c.getHTML(ctx, engPath)
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}

		formAction, csrfToken, hiddenFields, hasForm, alreadyAccepted, err := parseRulesAcceptForm(body)
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}
		if !hasForm {
			if alreadyAccepted {
				return nil
			}
			if jsonReason != "" {
				return fmt.Errorf("gobugfree: accept terms %s: rules acceptance form not found (json fallback: %s)", handle, jsonReason)
			}
			return fmt.Errorf("gobugfree: accept terms %s: rules acceptance form not found", handle)
		}

		postPath := resolveRulesAcceptPath(formAction, defaultAcceptPath)
		form := url.Values{}
		hasCSRFField := false
		for k, vals := range hiddenFields {
			form[k] = append([]string(nil), vals...)
			if isCSRFFieldName(k) && len(vals) > 0 && strings.TrimSpace(vals[0]) != "" {
				hasCSRFField = true
			}
		}
		if csrfToken != "" && !hasCSRFField {
			form.Set("csrf_token", csrfToken)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+postPath, strings.NewReader(form.Encode()))
		if err != nil {
			return fmt.Errorf("gobugfree: accept terms %s: %w", handle, err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "text/html,application/json")
		req.Header.Set("Origin", c.base.Scheme+"://"+c.base.Host)
		req.Header.Set("Referer", c.base.String()+engPath)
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
		if jsonReason != "" {
			return fmt.Errorf("gobugfree: accept terms %s: %w (json fallback: %s)", handle, decodeStatusError(res), jsonReason)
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
