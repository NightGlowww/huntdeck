package yeswehack

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

var _ platform.TestCredentialFetcher = (*Client)(nil)

type ywhPoolCounters struct {
	Credentials          *int `json:"credentials"`
	CredentialsAvailable *int `json:"credentials_available"`
	CredentialRequests   *int `json:"credential_requests"`
	CredentialsRequested *int `json:"credentials_requested"`
}

type ywhCredentialPool struct {
	Slug                      string          `json:"slug"`
	Name                      string          `json:"name"`
	Description               string          `json:"description"`
	Type                      string          `json:"type"`   // "classic" or "email"
	Status                    string          `json:"status"` // "A", "I", "R"
	RemainingCredentialNumber *int            `json:"remaining_credential_number"`
	Counters                  ywhPoolCounters `json:"counters"`
}

type ywhCredentialRef struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type ywhHunterCredential struct {
	ID         flexID            `json:"id"`
	Status     string            `json:"status"` // "A", "F", "REQ", "R"
	Username   string            `json:"username"`
	Login      string            `json:"login"`
	Email      string            `json:"email"`
	Password   string            `json:"password"`
	Token      string            `json:"token"`
	Extra      string            `json:"extra"`
	Details    string            `json:"details"`
	Comment    string            `json:"comment"`
	AssignedAt string            `json:"assigned_at"`
	CreatedAt  string            `json:"created_at"`
	RevokedAt  string            `json:"revoked_at"`
	Pool       *ywhCredentialRef `json:"credential_pool"`
}

type ywhCredentialRequest struct {
	ID        flexID            `json:"id"`
	CreatedAt string            `json:"created_at"`
	Status    string            `json:"status"`
	Pool      *ywhCredentialRef `json:"credential_pool"`
}

type ywhHunterCredentialsResp struct {
	Credentials        []ywhHunterCredential  `json:"credentials"`
	CredentialRequests []ywhCredentialRequest `json:"credential_requests"`
}

func (c *Client) fetchCredentialPools(ctx context.Context, handle string) ([]ywhCredentialPool, error) {
	var resp struct {
		Items []ywhCredentialPool `json:"items"`
	}
	u := fmt.Sprintf("%s/programs/%s/credential-pools", c.base, url.PathEscape(handle))
	if err := c.getJSON(ctx, u, &resp); err != nil {
		return nil, err
	}
	return resp.Items, nil
}

func (c *Client) fetchHunterCredentials(ctx context.Context, handle string) (ywhHunterCredentialsResp, error) {
	var resp ywhHunterCredentialsResp
	u := fmt.Sprintf("%s/programs/%s/hunter/credentials", c.base, url.PathEscape(handle))
	if err := c.getJSON(ctx, u, &resp); err != nil {
		if errors.Is(err, errNotFound) {
			return ywhHunterCredentialsResp{}, nil
		}
		return ywhHunterCredentialsResp{}, err
	}
	return resp, nil
}

// TestCredentials implements platform.TestCredentialFetcher.
// Credential values are treated as secrets and never logged or placed in errors.
func (c *Client) TestCredentials(ctx context.Context, handle string, scopeIDs []string) ([]platform.TestCredential, error) {
	if !c.authenticated() {
		return nil, platform.ErrNoWebLogin
	}
	pools, err := c.fetchCredentialPools(ctx, handle)
	if err != nil {
		if errors.Is(err, errNotFound) {
			var probe struct{}
			if perr := c.getJSON(ctx, fmt.Sprintf("%s/programs/%s", c.base, url.PathEscape(handle)), &probe); errors.Is(perr, errNotFound) {
				return nil, fmt.Errorf("yeswehack: %s: %w", handle, platform.ErrProgramNotFound)
			}
			pools = nil
		} else if errors.Is(err, platform.ErrScopeUnavailable) {
			return nil, nil
		} else {
			return nil, fmt.Errorf("yeswehack: %s: test credentials: %w", handle, err)
		}
	}

	hunter, err := c.fetchHunterCredentials(ctx, handle)
	if err != nil {
		if errors.Is(err, platform.ErrScopeUnavailable) {
			return nil, nil
		}
		return nil, fmt.Errorf("yeswehack: %s: hunter credentials: %w", handle, err)
	}

	return mergeCredentialState(pools, hunter, scopeIDs), nil
}

// ClaimTestCredential implements platform.TestCredentialFetcher by claiming one
// credential from a classic credential pool, then reading back the entry.
func (c *Client) ClaimTestCredential(ctx context.Context, handle, scopeID string) (platform.TestCredential, error) {
	if !c.authenticated() {
		return platform.TestCredential{}, platform.ErrNoWebLogin
	}
	pools, err := c.fetchCredentialPools(ctx, handle)
	if err != nil {
		if errors.Is(err, errNotFound) {
			var probe struct{}
			if perr := c.getJSON(ctx, fmt.Sprintf("%s/programs/%s", c.base, url.PathEscape(handle)), &probe); errors.Is(perr, errNotFound) {
				return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: %w", handle, platform.ErrProgramNotFound)
			}
			return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: %w", handle, platform.ErrNotOffered)
		}
		return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: claim test credentials: %w", handle, err)
	}

	var target *ywhCredentialPool
	for i := range pools {
		if pools[i].Slug == scopeID {
			target = &pools[i]
			break
		}
	}
	if target == nil || (target.Status != "" && target.Status != "A") {
		return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: %s: %w", handle, scopeID, platform.ErrNotOffered)
	}
	if strings.EqualFold(target.Type, "email") {
		return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: email credential pools require manual request", scopeID)
	}
	if avail := poolAvailable(*target); avail != nil && *avail <= 0 {
		return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: %w", scopeID, platform.ErrNoneLeft)
	}

	askURL := fmt.Sprintf("%s/programs/%s/hunter/ask-credentials/%s/classic", c.base, url.PathEscape(handle), url.PathEscape(scopeID))
	if err := c.postAuthedJSON(ctx, askURL, nil, nil); err != nil {
		var se *httpStatusError
		if errors.Is(err, errNotFound) || (errors.As(err, &se) && (se.code == http.StatusBadRequest || se.code == http.StatusConflict || se.code == http.StatusUnprocessableEntity)) {
			return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: %w", scopeID, platform.ErrNoneLeft)
		}
		return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: claim test credentials: %w", handle, err)
	}

	entries, err := c.TestCredentials(ctx, handle, []string{scopeID})
	if err != nil {
		return platform.TestCredential{}, err
	}
	for _, tc := range entries {
		if tc.ScopeID == scopeID {
			return tc, nil
		}
	}
	return platform.TestCredential{}, fmt.Errorf("yeswehack: %s: claimed credential did not appear for pool %s", handle, scopeID)
}

func mergeCredentialState(pools []ywhCredentialPool, hunter ywhHunterCredentialsResp, scopeIDs []string) []platform.TestCredential {
	poolBySlug := map[string]ywhCredentialPool{}
	order := make([]string, 0, len(pools))
	for _, p := range pools {
		slug := strings.TrimSpace(p.Slug)
		if slug == "" {
			continue
		}
		p.Slug = slug
		if _, exists := poolBySlug[slug]; !exists {
			order = append(order, slug)
		}
		poolBySlug[slug] = p
	}

	credsByPool := map[string][]ywhHunterCredential{}
	poolNames := map[string]string{}
	extraOrder := []string{}
	addExtraPool := func(slug, name string) {
		if _, exists := poolBySlug[slug]; !exists && !slices.Contains(extraOrder, slug) {
			extraOrder = append(extraOrder, slug)
		}
		if name != "" && poolNames[slug] == "" {
			poolNames[slug] = name
		}
	}

	for _, cr := range hunter.Credentials {
		if cr.Pool == nil {
			continue
		}
		slug := strings.TrimSpace(cr.Pool.Slug)
		if slug == "" {
			continue
		}
		credsByPool[slug] = append(credsByPool[slug], cr)
		addExtraPool(slug, cr.Pool.Name)
	}

	reqsByPool := map[string]ywhCredentialRequest{}
	for _, rq := range hunter.CredentialRequests {
		if rq.Pool == nil {
			continue
		}
		slug := strings.TrimSpace(rq.Pool.Slug)
		if slug == "" {
			continue
		}
		if _, exists := reqsByPool[slug]; !exists {
			reqsByPool[slug] = rq
		}
		addExtraPool(slug, rq.Pool.Name)
	}

	for _, sid := range scopeIDs {
		if slug := strings.TrimSpace(sid); slug != "" {
			addExtraPool(slug, "")
		}
	}

	sort.Strings(extraOrder)
	order = append(order, extraOrder...)

	out := make([]platform.TestCredential, 0, len(order))
	for _, slug := range order {
		pool, offeredPool := poolBySlug[slug]
		scopeLabel := firstNonEmpty(strings.TrimSpace(pool.Name), strings.TrimSpace(poolNames[slug]), slug)
		tc := platform.TestCredential{
			ScopeID:      slug,
			Scope:        scopeLabel,
			Offered:      offeredPool && (pool.Status == "" || pool.Status == "A"),
			Instructions: strings.TrimSpace(pool.Description),
		}
		if offeredPool {
			tc.Available = poolAvailable(pool)
		}

		if cred, hasCred := pickCred(credsByPool[slug]); hasCred {
			if cred.Status == "REQ" {
				tc.Asked = true
				tc.AskedAt = parseTimePtr(cred.CreatedAt)
			} else {
				tc.Held = true
				tc.ID = string(cred.ID)
				tc.Revoked = cred.Status == "R" || strings.TrimSpace(cred.RevokedAt) != ""
				tc.ClaimedAt = firstTimePtr(cred.AssignedAt, cred.CreatedAt)
				tc.Details = firstNonEmpty(strings.TrimSpace(cred.Details), strings.TrimSpace(cred.Comment))
				vals := map[string]string{}
				for k, v := range map[string]string{
					"username": cred.Username,
					"login":    cred.Login,
					"email":    cred.Email,
					"password": cred.Password,
					"token":    cred.Token,
					"extra":    cred.Extra,
				} {
					if trimmed := strings.TrimSpace(v); trimmed != "" {
						vals[k] = trimmed
					}
				}
				if len(vals) > 0 {
					tc.Values = vals
				}
			}
		}
		if rq, hasReq := reqsByPool[slug]; hasReq {
			tc.Asked = true
			if tc.AskedAt == nil {
				tc.AskedAt = parseTimePtr(rq.CreatedAt)
			}
		}

		if tc.Offered || tc.Held || tc.Asked || slices.Contains(scopeIDs, slug) {
			out = append(out, tc)
		}
	}
	return out
}

func poolAvailable(p ywhCredentialPool) *int {
	if p.RemainingCredentialNumber != nil {
		v := *p.RemainingCredentialNumber
		return &v
	}
	if p.Counters.CredentialsAvailable != nil {
		v := *p.Counters.CredentialsAvailable
		return &v
	}
	return nil
}

func pickCred(creds []ywhHunterCredential) (ywhHunterCredential, bool) {
	if len(creds) == 0 {
		return ywhHunterCredential{}, false
	}
	// Prefer active/assigned over requested or revoked.
	for _, c := range creds {
		if c.Status != "R" && c.Status != "REQ" && strings.TrimSpace(c.RevokedAt) == "" {
			return c, true
		}
	}
	for _, c := range creds {
		if c.Status == "REQ" {
			return c, true
		}
	}
	return creds[0], true
}

func parseTimePtr(raw string) *time.Time {
	t := parseInviteTime(raw)
	if t.IsZero() {
		return nil
	}
	return &t
}

func firstTimePtr(vals ...string) *time.Time {
	t := parseInviteTime(vals...)
	if t.IsZero() {
		return nil
	}
	return &t
}
