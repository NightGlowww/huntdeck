package bugcrowd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Test credentials (platform.TestCredentialFetcher and
// TestCredentialAsker), as the brief's "Credentials" section reads and
// sets them, with the login:
//
//	GET  /engagements/{code}/credentials.json   the sets handed to the user
//	                                            (name and value each), and
//	                                            whether one is available,
//	                                            more can be had (top-up), or
//	                                            a request is pending
//	POST /engagements/{code}/credentials         "Get credentials": a set
//	POST /engagements/{code}/credential_requests "Request credentials", when
//	                                            none are left
//
// with the brief page's CSRF token (verified live 2026-12-01). A program
// hands them out for the whole engagement, not a target: one entry,
// platform.ProgramWide. A brief without credentials set up has no
// credentialsUrl, and its credentials.json answers 404.
//
// Credential values never go into errors or logs.

// programWideScope is the identifier shown for the program-wide entry.
const programWideScope = "(whole program)"

type credentialsJSON struct {
	Display      bool      `json:"displayCredentials"`
	SetAvailable bool      `json:"credentialsSetAvailable"`
	TopUppable   bool      `json:"topUppable"`
	Disabled     bool      `json:"requestDisabled"`
	Path         string    `json:"credentialsPath"`
	RequestsPath string    `json:"credentialRequestsPath"`
	Pending      *struct{} `json:"pendingCredentialRequest"`
	Credentials  []struct {
		ID           string `json:"id"`
		Bucket       string `json:"bucketName"`
		Value        string `json:"value"`
		Traffic      bool   `json:"isTrafficControlCredential"`
		DownloadPath string `json:"TcCredentialDownloadPath"`
	} `json:"credentials"`
}

// credentials reads the engagement's credentials.json; ok is false if it
// has none set up (404).
func (c *Client) credentials(ctx context.Context, handle string) (credentialsJSON, bool, error) {
	var out credentialsJSON
	if !c.authenticated() {
		return out, false, platform.ErrNoWebLogin
	}
	if err := c.ensureSession(ctx); err != nil {
		return out, false, err
	}
	res, err := c.get(ctx, c.base.String()+"/engagements/"+url.PathEscape(handle)+"/credentials.json", "application/json")
	switch {
	case err != nil:
		return out, false, err
	case res.StatusCode == http.StatusNotFound:
		return out, false, nil
	case isRedirect(res.StatusCode):
		return out, false, ErrSessionExpired
	case (res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotAcceptable) && !isJSON(res):
		return out, false, ErrBlocked
	case res.StatusCode != http.StatusOK:
		return out, false, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if err := json.Unmarshal(res.Body, &out); err != nil {
		return out, false, errors.New("decode credentials: the answer isn't the JSON expected")
	}
	return out, true, nil
}

// TestCredentials implements platform.TestCredentialFetcher: the program's
// one entry, if it hands credentials out.
func (c *Client) TestCredentials(ctx context.Context, handle string, _ []string) ([]platform.TestCredential, error) {
	cj, ok, err := c.credentials(ctx, handle)
	if err != nil {
		return nil, fmt.Errorf("bugcrowd: %s: test credentials: %w", handle, err)
	}
	if !ok {
		return nil, nil
	}
	tc := convertCredentials(c.base.String(), cj)
	if !tc.Offered && !tc.Held {
		return nil, nil
	}
	return []platform.TestCredential{tc}, nil
}

func convertCredentials(base string, cj credentialsJSON) platform.TestCredential {
	avail := 0
	if cj.SetAvailable {
		avail = 1
	}
	tc := platform.TestCredential{ScopeID: platform.ProgramWide, Scope: programWideScope, Available: &avail,
		Offered: cj.Display || cj.SetAvailable || cj.Path != "" || cj.RequestsPath != "",
		TopUp:   cj.TopUppable,
		// The page offers "Request credentials" only to a user holding
		// none, with none available (and shows a pending request instead).
		Requestable: cj.RequestsPath != "" && !cj.Disabled && !cj.SetAvailable && len(cj.Credentials) == 0,
		Asked:       cj.Pending != nil}
	if len(cj.Credentials) == 0 {
		return tc
	}
	tc.Held, tc.Values = true, map[string]string{}
	var ids []string
	for _, cr := range cj.Credentials {
		if cr.ID != "" {
			ids = append(ids, cr.ID)
		}
		name := strings.TrimSpace(cr.Bucket)
		if name == "" {
			name = "credential"
		}
		key := name
		for n := 2; tc.Values[key] != ""; n++ {
			key = fmt.Sprintf("%s (%d)", name, n)
		}
		tc.Values[key] = cr.Value
		if cr.Traffic && strings.HasPrefix(cr.DownloadPath, "/") {
			tc.Values[key+" download"] = base + cr.DownloadPath
		}
	}
	sort.Strings(ids)
	tc.ID = strings.Join(ids, ",")
	return tc
}

// ClaimTestCredential implements platform.TestCredentialFetcher as "Get
// credentials" does, when a set is available or the user's set can be
// topped up; otherwise platform.ErrNoneLeft.
func (c *Client) ClaimTestCredential(ctx context.Context, handle, scopeID string) (platform.TestCredential, error) {
	if scopeID != platform.ProgramWide {
		return platform.TestCredential{}, fmt.Errorf("bugcrowd: %s: %s: %w", handle, scopeID, platform.ErrNotOffered)
	}
	cj, ok, err := c.credentials(ctx, handle)
	if err != nil {
		return platform.TestCredential{}, fmt.Errorf("bugcrowd: %s: claim test credentials: %w", handle, err)
	}
	cur := convertCredentials(c.base.String(), cj)
	switch {
	case !ok || cj.Path == "":
		return platform.TestCredential{}, fmt.Errorf("bugcrowd: %s: %w", handle, platform.ErrNotOffered)
	case cur.Held && !cj.TopUppable:
		return cur, nil
	case !cj.SetAvailable && !cj.TopUppable, !cur.Held && cj.Disabled: // the button is greyed out
		return platform.TestCredential{}, fmt.Errorf("bugcrowd: %s: claim test credentials: %w", handle, platform.ErrNoneLeft)
	}
	if err := c.postFromBrief(ctx, handle, cj.Path); err != nil {
		return platform.TestCredential{}, fmt.Errorf("bugcrowd: %s: claim test credentials: %w", handle, err)
	}
	after, ok, err := c.credentials(ctx, handle)
	if err != nil || !ok {
		return platform.TestCredential{}, fmt.Errorf("bugcrowd: %s: claim test credentials: read after: %w", handle, errors.Join(err, errors.New("none set up")))
	}
	return convertCredentials(c.base.String(), after), nil
}

// AskTestCredentials implements platform.TestCredentialAsker as "Request
// credentials" does: Bugcrowd asks the program to hand the user a set.
// Nothing is sent while a request is pending.
func (c *Client) AskTestCredentials(ctx context.Context, handle, scopeID, _ string) error {
	if scopeID != platform.ProgramWide {
		return fmt.Errorf("bugcrowd: %s: %s: %w", handle, scopeID, platform.ErrNotOffered)
	}
	cj, ok, err := c.credentials(ctx, handle)
	switch {
	case err != nil:
		return fmt.Errorf("bugcrowd: %s: request test credentials: %w", handle, err)
	case !ok || cj.RequestsPath == "" || cj.Disabled:
		return fmt.Errorf("bugcrowd: %s: credentials can't be requested: %w", handle, platform.ErrNotOffered)
	case cj.Pending != nil:
		return nil
	}
	if err := c.postFromBrief(ctx, handle, cj.RequestsPath); err != nil {
		return fmt.Errorf("bugcrowd: %s: request test credentials: %w", handle, err)
	}
	return nil
}

// TestCredentialAliases implements platform.TestCredentialAsker: Bugcrowd
// asks for none.
func (c *Client) TestCredentialAliases(string, time.Time) []string { return nil }

// postFromBrief posts to path (one of the brief's own) with the brief
// page's CSRF token, as its buttons do. Never retried: it has an effect.
func (c *Client) postFromBrief(ctx context.Context, handle, path string) error {
	if !strings.HasPrefix(path, "/engagements/") {
		return fmt.Errorf("unexpected path %q", path)
	}
	brief := c.base.String() + "/engagements/" + url.PathEscape(handle)
	page, err := c.get(ctx, brief, "text/html")
	switch {
	case err != nil:
		return fmt.Errorf("brief page: %w", err)
	case isRedirect(page.StatusCode):
		return ErrSessionExpired
	case page.StatusCode != http.StatusOK:
		return fmt.Errorf("brief page: HTTP %d", page.StatusCode)
	}
	token := metaContent(page.Body, "csrf-token")
	if token == "" {
		return errors.New("the brief page has no CSRF token (layout changed?)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+path, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-CSRF-TOKEN", token)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Origin", c.base.String())
	req.Header.Set("Referer", brief)
	res, err := c.login.Do(ctx, req)
	switch {
	case err != nil:
		return err
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case isRedirect(res.StatusCode):
		return ErrSessionExpired
	default:
		if why := refusal(res.Body); why != "" {
			return fmt.Errorf("HTTP %d: %s", res.StatusCode, why)
		}
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
}

// refusal is the reason a JSON answer gives for refusing ("error",
// "message" or "errors"), on one line and short; "" if it gives none. A
// refusal carries no credential values.
func refusal(body []byte) string {
	var r struct {
		Error   any `json:"error"`
		Message any `json:"message"`
		Errors  any `json:"errors"`
	}
	if json.Unmarshal(body, &r) != nil {
		return ""
	}
	var parts []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			parts = append(parts, v)
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(v[k])
			}
		}
	}
	walk(r.Error)
	walk(r.Message)
	walk(r.Errors)
	why := strings.Join(strings.Fields(strings.Join(parts, "; ")), " ")
	if len(why) > 160 {
		why = why[:160] + "…"
	}
	return why
}
