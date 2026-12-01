package hackerone

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
)

// Test credentials (platform.TestCredentialFetcher and
// TestCredentialAsker), from the website's GraphQL with the website login.
// A program's scope entries either hand out credentials from a pool
// (structured_scopes has_credentials: credentials_available_count left,
// and the set the signed-in hacker claimed, claimed_credential: a hash of
// values such as username and password, the program's notes, whether it
// was revoked), or are asked for through the program's credential
// inquiry (has_credential_inquiry): a question the hacker answers once,
// after which the program assigns a set by hand. One request reads a
// program's entries of both kinds, and any named by ID (ids: the
// program's own only). Claiming one is the claimAssetCredential mutation
// (the website's "Get credentials"); answering an inquiry
// createCredentialInquiryResponse. Both are sent only when HuntDeck's
// rules or the user ask (internal/testcreds).
//
// Credential values never go into errors or logs.

// credScopeFields are the GraphQL fields read of a scope entry: field
// names, not credentials.
//
//nolint:gosec // G101: GraphQL field names, not credentials
const credScopeFields = `_id asset_identifier credentials_available_count
claimed_credential { _id claimed_at revoked credentials account_details }
credential_inquiry { id description credential_inquiry_responses(first: 20) { nodes { created_at user { username } } } }`

const credQuery = `query TestCredentials($h: String!, $ids: [Int!]) { me { username }
team(handle: $h) { credential_instruction
pool: structured_scopes(first: 100, archived: false, has_credentials: true) { nodes { ` + credScopeFields + ` } }
inquiry: structured_scopes(first: 100, archived: false, has_credential_inquiry: true, has_credentials: false) { nodes { ` + credScopeFields + ` } }
known: structured_scopes(first: 100, ids: $ids) { nodes { ` + credScopeFields + ` } } } }`

type credScopeJSON struct {
	ID         string `json:"_id"`
	Identifier string `json:"asset_identifier"`
	Available  *int   `json:"credentials_available_count"`
	Claimed    *struct {
		ID        string         `json:"_id"`
		ClaimedAt *string        `json:"claimed_at"`
		Revoked   *bool          `json:"revoked"`
		Values    map[string]any `json:"credentials"`
		Details   *string        `json:"account_details"`
	} `json:"claimed_credential"`
	Inquiry *struct {
		ID          string  `json:"id"`
		Description *string `json:"description"`
		Responses   *struct {
			Nodes []struct {
				CreatedAt *string `json:"created_at"`
				User      *struct {
					Username string `json:"username"`
				} `json:"user"`
			} `json:"nodes"`
		} `json:"credential_inquiry_responses"`
	} `json:"credential_inquiry"`
}

type credNodes struct {
	Nodes []credScopeJSON `json:"nodes"`
}

// scopeGID is a structured scope's global ID, as mutations take.
func scopeGID(id string) string {
	return base64.StdEncoding.EncodeToString([]byte("gid://hackerone/StructuredScope/" + id))
}

// TestCredentials implements platform.TestCredentialFetcher.
func (c *Client) TestCredentials(ctx context.Context, handle string, scopeIDs []string) ([]platform.TestCredential, error) {
	if !c.loggedIn() {
		return nil, ErrNoSession
	}
	ids := []int64{}
	for _, id := range scopeIDs {
		if n, err := strconv.ParseInt(id, 10, 64); err == nil && n > 0 {
			ids = append(ids, n)
		}
	}
	var data struct {
		Me *struct {
			Username string `json:"username"`
		} `json:"me"`
		Team *struct {
			Instruction *string   `json:"credential_instruction"`
			Pool        credNodes `json:"pool"`
			Inquiry     credNodes `json:"inquiry"`
			Known       credNodes `json:"known"`
		} `json:"team"`
	}
	if err := c.webGraphQLAliases(ctx, credQuery, map[string]any{"h": handle, "ids": ids}, 0, &data); err != nil {
		return nil, fmt.Errorf("hackerone: %s: test credentials: %w", handle, err)
	}
	if data.Team == nil {
		return nil, fmt.Errorf("hackerone: %s: test credentials: %w", handle, platform.ErrProgramNotFound)
	}
	me := ""
	if data.Me != nil {
		me = data.Me.Username
	}
	instructions := deref(data.Team.Instruction)
	seen := map[string]bool{}
	var out []platform.TestCredential
	add := func(nodes []credScopeJSON, offered bool) {
		for _, n := range nodes {
			if n.ID == "" || seen[n.ID] {
				continue
			}
			seen[n.ID] = true
			out = append(out, convertCredScope(n, offered, instructions, me))
		}
	}
	add(data.Team.Pool.Nodes, true)
	add(data.Team.Inquiry.Nodes, true)
	add(data.Team.Known.Nodes, false)
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out, nil
}

func convertCredScope(n credScopeJSON, offered bool, instructions, me string) platform.TestCredential {
	tc := platform.TestCredential{ScopeID: n.ID, Scope: n.Identifier, Offered: offered, Available: n.Available,
		Instructions: strings.TrimSpace(instructions)}
	if q := n.Inquiry; q != nil {
		tc.Inquiry, tc.InquiryID = strings.TrimSpace(deref(q.Description)), q.ID
		if q.Responses != nil {
			for _, r := range q.Responses.Nodes {
				if me != "" && r.User != nil && !strings.EqualFold(r.User.Username, me) {
					continue // someone else's (a hacker sees only their own, but be sure)
				}
				tc.Asked = true
				if at := parseTime(r.CreatedAt); at != nil && (tc.AskedAt == nil || at.After(*tc.AskedAt)) {
					tc.AskedAt = at
				}
			}
		}
	}
	if cl := n.Claimed; cl != nil {
		tc.Held, tc.ID, tc.ClaimedAt = true, cl.ID, parseTime(cl.ClaimedAt)
		tc.Revoked = cl.Revoked != nil && *cl.Revoked
		tc.Details = strings.TrimSpace(deref(cl.Details))
		tc.Values = map[string]string{}
		for k, v := range cl.Values {
			switch v := v.(type) {
			case nil:
			case string:
				tc.Values[k] = v
			default:
				b, _ := json.Marshal(v)
				tc.Values[k] = string(b)
			}
		}
	}
	return tc
}

// noneLeft matches HackerOne's answers when a pool is empty.
var noneLeft = regexp.MustCompile(`(?i)(no|not|none)\b.*\b(available|left|remaining)|exhausted|run out`)

// ClaimTestCredential implements platform.TestCredentialFetcher. It reads
// the entry first: one of another program, or that hands none out, is
// refused, and if the user already holds a set it's returned unclaimed.
func (c *Client) ClaimTestCredential(ctx context.Context, handle, scopeID string) (platform.TestCredential, error) {
	cur, err := c.credEntry(ctx, handle, scopeID)
	if err != nil {
		return platform.TestCredential{}, err
	}
	switch {
	case cur == nil || !cur.Offered:
		return platform.TestCredential{}, fmt.Errorf("hackerone: %s: scope entry %s: %w", handle, scopeID, platform.ErrNotOffered)
	case cur.Held && !cur.Revoked:
		return *cur, nil
	}
	const mutation = `mutation ClaimTestCredential($input: ClaimAssetCredentialInput!) { claimAssetCredential(input: $input) {
		was_successful errors(first: 5) { edges { node { type message } } } structured_scope { _id } } }`
	var res struct {
		Claim *struct {
			OK     bool        `json:"was_successful"`
			Errors *errorEdges `json:"errors"`
		} `json:"claimAssetCredential"`
	}
	if err := c.webGraphQLAliases(ctx, mutation, map[string]any{"input": map[string]any{"structured_scope_id": scopeGID(scopeID)}}, 0, &res); err != nil {
		return platform.TestCredential{}, fmt.Errorf("hackerone: %s: claim test credentials: %w", handle, err)
	}
	if res.Claim == nil || !res.Claim.OK {
		msg := ""
		if res.Claim != nil {
			msg = res.Claim.Errors.join()
		}
		if noneLeft.MatchString(msg) || (msg == "" && cur.Available != nil && *cur.Available == 0) {
			return platform.TestCredential{}, fmt.Errorf("hackerone: %s: claim test credentials: %w (%s)", handle, platform.ErrNoneLeft, msg)
		}
		if msg == "" {
			msg = "HackerOne didn't hand any out"
		}
		return platform.TestCredential{}, fmt.Errorf("hackerone: %s: claim test credentials: %s", handle, msg)
	}
	after, err := c.credEntry(ctx, handle, scopeID)
	if err != nil {
		return platform.TestCredential{}, err
	}
	if after == nil {
		return platform.TestCredential{}, fmt.Errorf("hackerone: %s: claim test credentials: the entry is gone", handle)
	}
	return *after, nil
}

// credEntry is the program's entry scopeID, or nil if it has none by that ID.
func (c *Client) credEntry(ctx context.Context, handle, scopeID string) (*platform.TestCredential, error) {
	all, err := c.TestCredentials(ctx, handle, []string{scopeID})
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ScopeID == scopeID {
			return &all[i], nil
		}
	}
	return nil, nil //nolint:nilnil // none by that ID
}

// AskTestCredentials implements platform.TestCredentialAsker: it answers
// the entry's credential inquiry with answer, consenting to the program's
// terms, unless it was answered already.
func (c *Client) AskTestCredentials(ctx context.Context, handle, scopeID, answer string) error {
	cur, err := c.credEntry(ctx, handle, scopeID)
	if err != nil {
		return err
	}
	switch {
	case cur == nil || cur.InquiryID == "":
		return fmt.Errorf("hackerone: %s: scope entry %s has no credential inquiry: %w", handle, scopeID, platform.ErrNotOffered)
	case cur.Asked:
		return nil
	}
	const mutation = `mutation AnswerCredentialInquiry($input: CreateCredentialInquiryResponseInput!) { createCredentialInquiryResponse(input: $input) {
		was_successful errors(first: 5) { edges { node { type message } } } } }`
	var res struct {
		Answer *struct {
			OK     bool        `json:"was_successful"`
			Errors *errorEdges `json:"errors"`
		} `json:"createCredentialInquiryResponse"`
	}
	vars := map[string]any{"input": map[string]any{"credential_inquiry_id": cur.InquiryID, "details": answer, "consented": true}}
	if err := c.webGraphQLAliases(ctx, mutation, vars, 0, &res); err != nil {
		return fmt.Errorf("hackerone: %s: answer credential inquiry: %w", handle, err)
	}
	if res.Answer == nil || !res.Answer.OK {
		msg := "HackerOne didn't take the answer"
		if res.Answer != nil && res.Answer.Errors.join() != "" {
			msg = res.Answer.Errors.join()
		}
		return fmt.Errorf("hackerone: %s: answer credential inquiry: %s", handle, msg)
	}
	return nil
}

// TestCredentialAliases implements platform.TestCredentialAsker: two of
// the user's @wearehackerone.com aliases, made for the program and the
// time, so each account a program makes has an address of its own.
func (c *Client) TestCredentialAliases(handle string, now time.Time) []string {
	if c.account == "" {
		return nil
	}
	slug := strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(handle), "-"), "-")
	stamp := now.Unix()
	return []string{
		fmt.Sprintf("%s+%s-cred-a-%d@wearehackerone.com", c.account, slug, stamp),
		fmt.Sprintf("%s+%s-cred-b-%d@wearehackerone.com", c.account, slug, stamp),
	}
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// errorEdges is a mutation's errors connection.
type errorEdges struct {
	Edges []struct {
		Node struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"node"`
	} `json:"edges"`
}

func (e *errorEdges) join() string {
	if e == nil {
		return ""
	}
	var msgs []string
	for _, ed := range e.Edges {
		if m := strings.TrimSpace(ed.Node.Message); m != "" {
			msgs = append(msgs, m)
		}
	}
	return strings.Join(msgs, "; ")
}

// webGraphQLAliases is webGraphQL for a query whose aliases t0..t(n-1)
// may each fail alone without failing the rest.
func (c *Client) webGraphQLAliases(ctx context.Context, query string, vars map[string]any, aliases int, into any) error {
	for attempt := 0; ; attempt++ {
		if err := c.ensureSession(ctx, attempt > 0); err != nil {
			return err
		}
		status, err := c.gql(ctx, true, query, vars, aliases, into)
		if attempt == 0 && status == http.StatusForbidden {
			continue
		}
		return err
	}
}
