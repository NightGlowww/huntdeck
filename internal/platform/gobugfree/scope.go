package gobugfree

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"golang.org/x/net/publicsuffix"
)

type engagementDetailJSON struct {
	OrgSlug                   string            `json:"orgSlug"`
	OrgName                   string            `json:"orgName"`
	OrgAbout                  string            `json:"orgAbout"`
	Slug                      string            `json:"slug"`
	Title                     string            `json:"title"`
	Kind                      string            `json:"kind"`
	Status                    string            `json:"status"`
	Summary                   string            `json:"summary"`
	RequiredVerificationLevel string            `json:"requiredVerificationLevel"`
	Locked                    bool              `json:"locked"`
	BriefingAccessible        bool              `json:"briefingAccessible"`
	NDARequired               bool              `json:"ndaRequired"`
	NDAAccepted               bool              `json:"ndaAccepted"`
	RulesAccepted             bool              `json:"rulesAccepted"`
	rulesStateKnown           bool              `json:"-"`
	StartsOn                  string            `json:"startsOn"`
	EndsOn                    string            `json:"endsOn"`
	UpdatedAt                 string            `json:"updatedAt"`
	Scope                     []scopeEntryJSON  `json:"scope"`
	ScopeEntries              []scopeEntryJSON  `json:"scopeEntries"`
	Assets                    []scopeEntryJSON  `json:"assets"`
	Targets                   []scopeEntryJSON  `json:"targets"`
	Bounty                    []bountyEntryJSON `json:"bounty"`
	BountyLevels              []bountyEntryJSON `json:"bountyLevels"`
	Rewards                   []bountyEntryJSON `json:"rewards"`
	Program                   programBodyJSON   `json:"program"`
	AccessData                flexibleText      `json:"accessData"`
	TestAccounts              flexibleText      `json:"testAccounts"`
	SafeHarbor                string            `json:"safeHarbor"`
	RulesText                 string            `json:"rulesText"`
	Notes                     string            `json:"notes"`
	Leaderboard               []leaderboardJSON `json:"leaderboard"`
}

type scopeEntryJSON struct {
	ScopeEntryID string `json:"scopeEntryId"`
	Pattern      string `json:"pattern"`
	Target       string `json:"target"`
	Value        string `json:"value"`
	Kind         string `json:"kind"`
	AssetType    string `json:"assetType"`
	Type         string `json:"type"`
	InScope      bool   `json:"inScope"`
	Description  string `json:"description"`
	Instructions string `json:"instructions"`
}

type bountyEntryJSON struct {
	Severity string  `json:"severity"`
	Min      float64 `json:"min"`
	Max      float64 `json:"max"`
	Currency string  `json:"currency"`
	Text     string  `json:"text"`
}

type extraSectionJSON struct {
	Heading string `json:"heading"`
	Body    string `json:"body"`
}

// flexibleText unmarshals string, []string, or arbitrary JSON objects/arrays
// (such as credential card objects) into clean Markdown text.
type flexibleText string

func (f *flexibleText) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		*f = flexibleText(strings.TrimSpace(s))
		return nil
	}
	var lines []string
	if err := json.Unmarshal(trimmed, &lines); err == nil {
		var kept []string
		for _, ln := range lines {
			if ln = strings.TrimSpace(ln); ln != "" {
				kept = append(kept, ln)
			}
		}
		*f = flexibleText(strings.Join(kept, "\n"))
		return nil
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return err
	}
	*f = flexibleText(formatFlexibleValue(v, trimmed))
	return nil
}

func formatFlexibleValue(v any, raw []byte) string {
	switch val := v.(type) {
	case nil:
		return ""
	case map[string]any:
		if len(val) == 0 {
			return ""
		}
		if card, ok := formatCredentialMap(val); ok {
			return card
		}
		return formatIndentedJSONFence(raw)
	case []any:
		if len(val) == 0 {
			return ""
		}
		var cards []string
		allCards := true
		for _, el := range val {
			if el == nil {
				continue
			}
			m, ok := el.(map[string]any)
			if !ok {
				allCards = false
				break
			}
			card, flat := formatCredentialMap(m)
			if !flat {
				allCards = false
				break
			}
			if card != "" {
				cards = append(cards, card)
			}
		}
		if allCards {
			return strings.Join(cards, "\n\n")
		}
		return formatIndentedJSONFence(raw)
	default:
		return strings.TrimSpace(fmt.Sprint(val))
	}
}

func formatCredentialMap(m map[string]any) (string, bool) {
	preferred := []string{
		"description",
		"accessRightsDescription",
		"role",
		"username",
		"email",
		"password",
		"url",
		"notes",
	}
	seen := make(map[string]bool, len(preferred))
	var extraKeys []string
	for k, v := range m {
		switch v.(type) {
		case map[string]any, []any:
			return "", false
		}
		if !slices.Contains(preferred, k) {
			extraKeys = append(extraKeys, k)
		}
	}
	sort.Strings(extraKeys)

	var lines []string
	appendKV := func(k string) {
		if seen[k] {
			return
		}
		seen[k] = true
		rawVal, ok := m[k]
		if !ok || rawVal == nil {
			return
		}
		valStr := strings.TrimSpace(fmt.Sprint(rawVal))
		if valStr == "" {
			return
		}
		lines = append(lines, k+": "+valStr)
	}
	for _, k := range preferred {
		appendKV(k)
	}
	for _, k := range extraKeys {
		appendKV(k)
	}
	if len(lines) == 0 {
		return "", true
	}
	return "```\n" + strings.Join(lines, "\n") + "\n```", true
}

func formatIndentedJSONFence(raw []byte) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return "```\n" + strings.TrimSpace(string(raw)) + "\n```"
	}
	return "```json\n" + strings.TrimSpace(buf.String()) + "\n```"
}

type programBodyJSON struct {
	Summary           string             `json:"summary"`
	ScopeNotes        string             `json:"scopeNotes"`
	RulesText         string             `json:"rulesText"`
	Rules             string             `json:"rules"`
	TestingAllowed    []string           `json:"testingAllowed"`
	TestingDisallowed []string           `json:"testingDisallowed"`
	QualifiedText     string             `json:"qualifiedText"`
	QualifiedVulns    []string           `json:"qualifiedVulns"`
	NonQualifiedText  string             `json:"nonQualifiedText"`
	NonQualifiedVulns []string           `json:"nonQualifiedVulns"`
	Procedure         []string           `json:"procedure"`
	AccessData        flexibleText       `json:"accessData"`
	TestAccounts      flexibleText       `json:"testAccounts"`
	Credentials       flexibleText       `json:"credentials"`
	AccessDataText    flexibleText       `json:"accessDataText"`
	Notes             string             `json:"notes"`
	SafeHarbor        string             `json:"safeHarbor"`
	ExtraSections     []extraSectionJSON `json:"extraSections"`
}

type leaderboardJSON struct {
	Rank   int    `json:"rank"`
	Handle string `json:"handle"`
	Points int    `json:"points"`
}

// FetchScope implements platform.Platform.
func (c *Client) FetchScope(ctx context.Context, p platform.Program) ([]platform.ScopeEntry, error) {
	entries, _, err := c.FetchScopeDetail(ctx, p)
	return entries, err
}

// FetchScopeDetail implements platform.ScopeDetailFetcher.
func (c *Client) FetchScopeDetail(ctx context.Context, p platform.Program) ([]platform.ScopeEntry, platform.ScopeDetail, error) {
	orgSlug, slug, err := c.resolveOrgSlug(p)
	if err != nil {
		return nil, platform.ScopeDetail{}, err
	}
	if c.authenticated() {
		if err := c.ensureSession(ctx); err != nil {
			return nil, platform.ScopeDetail{}, err
		}
	}

	d, err := c.fetchEngagementDetail(ctx, orgSlug, slug)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == http.StatusForbidden {
			return nil, platform.ScopeDetail{}, fmt.Errorf("gobugfree: engagement %s access forbidden: %w", p.Handle, platform.ErrScopeUnavailable)
		}
		return nil, platform.ScopeDetail{}, err
	}

	detail := buildScopeDetail(d, c.authenticated())
	if d.Locked && !d.BriefingAccessible {
		return nil, detail, fmt.Errorf("gobugfree: engagement %s is locked: %w", p.Handle, platform.ErrScopeUnavailable)
	}

	offersBounty := len(detail.Rewards) > 0 || strings.EqualFold(strings.TrimSpace(d.Kind), "bug_bounty")
	entries := convertScopeEntries(d.Scope, offersBounty)
	return entries, detail, nil
}

func (c *Client) fetchEngagementDetail(ctx context.Context, orgSlug, slug string) (engagementDetailJSON, error) {
	publicPath := "/public/engagements/" + url.PathEscape(orgSlug) + "/" + url.PathEscape(slug)
	if !c.authenticated() {
		body, err := c.getHTML(ctx, publicPath)
		if err != nil {
			return engagementDetailJSON{}, fmt.Errorf("gobugfree: engagement %s/%s detail: %w", orgSlug, slug, err)
		}
		d, err := parseEngagementHTML(body)
		if err != nil {
			return engagementDetailJSON{}, fmt.Errorf("gobugfree: engagement %s/%s detail: %w", orgSlug, slug, err)
		}
		return d, nil
	}

	authPath := "/engagements/" + url.PathEscape(orgSlug) + "/" + url.PathEscape(slug)
	var d engagementDetailJSON
	if err := c.getJSON(ctx, authPath, &d); err != nil {
		return engagementDetailJSON{}, fmt.Errorf("gobugfree: engagement %s/%s detail: %w", orgSlug, slug, err)
	}
	normalizeEngagementDetail(&d)

	needsSSR := (!d.Locked || d.BriefingAccessible) &&
		(len(d.Scope) == 0 ||
			len(d.Bounty) == 0 ||
			strings.TrimSpace(d.Program.SafeHarbor) == "" ||
			strings.TrimSpace(d.Program.RulesText) == "" ||
			strings.TrimSpace(string(d.Program.AccessData)) == "")
	if !needsSSR {
		return d, nil
	}

	if parsed, ok := c.fetchSSRDetail(ctx, authPath, publicPath); ok {
		mergeEngagementDetail(&d, parsed)
	}
	return d, nil
}

func (c *Client) fetchSSRDetail(ctx context.Context, authPath, publicPath string) (engagementDetailJSON, bool) {
	hasContent := func(p engagementDetailJSON) bool {
		return !p.Locked || len(p.Scope) > 0 || len(p.Bounty) > 0 ||
			strings.TrimSpace(p.Program.RulesText) != "" ||
			strings.TrimSpace(p.Program.SafeHarbor) != "" ||
			strings.TrimSpace(string(p.Program.AccessData)) != "" ||
			len(p.Program.ExtraSections) > 0 ||
			strings.TrimSpace(p.Program.Notes) != ""
	}
	for _, path := range []string{authPath, publicPath} {
		if path == "" {
			continue
		}
		body, err := c.getHTMLNoRefuse(ctx, path)
		if err != nil || len(body) == 0 {
			continue
		}
		p, err := parseEngagementHTML(body)
		if err != nil || !hasContent(p) {
			continue
		}
		return p, true
	}
	return engagementDetailJSON{}, false
}

func normalizeEngagementDetail(d *engagementDetailJSON) {
	if len(d.Scope) == 0 {
		switch {
		case len(d.ScopeEntries) > 0:
			d.Scope = d.ScopeEntries
		case len(d.Assets) > 0:
			d.Scope = d.Assets
		case len(d.Targets) > 0:
			d.Scope = d.Targets
		}
	}
	for i := range d.Scope {
		d.Scope[i].Pattern = firstNonEmpty(d.Scope[i].Pattern, d.Scope[i].Target, d.Scope[i].Value)
		d.Scope[i].Kind = firstNonEmpty(d.Scope[i].Kind, d.Scope[i].AssetType, d.Scope[i].Type)
	}
	if len(d.Bounty) == 0 {
		switch {
		case len(d.BountyLevels) > 0:
			d.Bounty = d.BountyLevels
		case len(d.Rewards) > 0:
			d.Bounty = d.Rewards
		}
	}
	d.Program.RulesText = firstNonEmpty(d.Program.RulesText, d.Program.Rules, d.RulesText)
	d.Program.SafeHarbor = firstNonEmpty(d.Program.SafeHarbor, d.SafeHarbor)
	d.Program.Notes = firstNonEmpty(d.Program.Notes, d.Notes)
	d.Program.AccessData = flexibleText(firstNonEmpty(
		string(d.Program.AccessData),
		string(d.Program.TestAccounts),
		string(d.Program.Credentials),
		string(d.Program.AccessDataText),
		string(d.AccessData),
		string(d.TestAccounts),
	))
}

func mergeEngagementDetail(dst *engagementDetailJSON, src engagementDetailJSON) {
	dst.OrgSlug = firstNonEmpty(dst.OrgSlug, src.OrgSlug)
	dst.OrgName = firstNonEmpty(dst.OrgName, src.OrgName)
	dst.OrgAbout = firstNonEmpty(dst.OrgAbout, src.OrgAbout)
	dst.Slug = firstNonEmpty(dst.Slug, src.Slug)
	dst.Title = firstNonEmpty(dst.Title, src.Title)
	dst.Kind = firstNonEmpty(dst.Kind, src.Kind)
	dst.Status = firstNonEmpty(dst.Status, src.Status)
	dst.Summary = firstNonEmpty(dst.Summary, src.Summary)
	dst.RequiredVerificationLevel = firstNonEmpty(dst.RequiredVerificationLevel, src.RequiredVerificationLevel)
	dst.NDARequired = dst.NDARequired || src.NDARequired
	dst.BriefingAccessible = dst.BriefingAccessible || src.BriefingAccessible
	dst.RulesAccepted = dst.RulesAccepted || src.RulesAccepted
	dst.rulesStateKnown = dst.rulesStateKnown || src.rulesStateKnown

	if len(dst.Scope) == 0 && len(src.Scope) > 0 {
		dst.Scope = src.Scope
	}
	if len(dst.Bounty) == 0 && len(src.Bounty) > 0 {
		dst.Bounty = src.Bounty
	}
	if len(dst.Leaderboard) == 0 && len(src.Leaderboard) > 0 {
		dst.Leaderboard = src.Leaderboard
	}

	dst.Program.Summary = firstNonEmpty(dst.Program.Summary, src.Program.Summary)
	dst.Program.ScopeNotes = firstNonEmpty(dst.Program.ScopeNotes, src.Program.ScopeNotes)
	dst.Program.RulesText = firstNonEmpty(dst.Program.RulesText, src.Program.RulesText)
	if len(dst.Program.TestingAllowed) == 0 && len(src.Program.TestingAllowed) > 0 {
		dst.Program.TestingAllowed = src.Program.TestingAllowed
	}
	if len(dst.Program.TestingDisallowed) == 0 && len(src.Program.TestingDisallowed) > 0 {
		dst.Program.TestingDisallowed = src.Program.TestingDisallowed
	}
	dst.Program.QualifiedText = firstNonEmpty(dst.Program.QualifiedText, src.Program.QualifiedText)
	if len(dst.Program.QualifiedVulns) == 0 && len(src.Program.QualifiedVulns) > 0 {
		dst.Program.QualifiedVulns = src.Program.QualifiedVulns
	}
	dst.Program.NonQualifiedText = firstNonEmpty(dst.Program.NonQualifiedText, src.Program.NonQualifiedText)
	if len(dst.Program.NonQualifiedVulns) == 0 && len(src.Program.NonQualifiedVulns) > 0 {
		dst.Program.NonQualifiedVulns = src.Program.NonQualifiedVulns
	}
	if len(dst.Program.Procedure) == 0 && len(src.Program.Procedure) > 0 {
		dst.Program.Procedure = src.Program.Procedure
	}
	dst.Program.AccessData = flexibleText(firstNonEmpty(string(dst.Program.AccessData), string(src.Program.AccessData)))
	dst.Program.Notes = firstNonEmpty(dst.Program.Notes, src.Program.Notes)
	dst.Program.SafeHarbor = firstNonEmpty(dst.Program.SafeHarbor, src.Program.SafeHarbor)
	appendExtraSections(&dst.Program.ExtraSections, src.Program.ExtraSections)
}

func appendExtraSections(dst *[]extraSectionJSON, src []extraSectionJSON) {
	if len(src) == 0 {
		return
	}
	seen := make(map[string]bool, len(*dst))
	for _, s := range *dst {
		if k := strings.ToLower(strings.TrimSpace(s.Heading)); k != "" {
			seen[k] = true
		}
	}
	for _, s := range src {
		h := strings.TrimSpace(s.Heading)
		b := strings.TrimSpace(s.Body)
		if h == "" || b == "" {
			continue
		}
		k := strings.ToLower(h)
		if seen[k] {
			continue
		}
		seen[k] = true
		*dst = append(*dst, extraSectionJSON{Heading: h, Body: b})
	}
}

var (
	// Matches descriptive label prefixes like "Website: example.com" or "Mobile App: com.example.app",
	// never matching URL schemes like "https://...".
	prefixLabelRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 _/-]{1,30}):\s+(.+)$`)
	// Matches trailing parenthetical notes separated by whitespace, e.g. "id.example.com (only misconfigurations)",
	// preserving inline alternations like "www.example.(com|co.uk)".
	trailingNoteRE = regexp.MustCompile(`^(.*?)\s+\(([^()]+)\)$`)
)

func looksLikeTarget(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, " \t") {
		return false
	}
	if strings.Contains(s, "://") || strings.Contains(s, ".") || strings.Contains(s, "*") {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return strings.Contains(s, "/")
}

// cleanScopePattern strips leading descriptive prefixes (e.g. "Website: "),
// trailing ": <label>" suffixes (e.g. "my.dev.example.ch: Portal"), and
// trailing parenthetical notes (e.g. " (only misconfigurations)") so the target
// parses cleanly with internal/scope while preserving notes for Instruction.
func cleanScopePattern(raw string) (cleaned, prefixNote, parenNote string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", ""
	}
	if m := trailingNoteRE.FindStringSubmatch(s); m != nil {
		if cand := strings.TrimSpace(m[1]); cand != "" {
			s = cand
			parenNote = strings.TrimSpace(m[2])
		}
	}
	var labelNotes []string
	if m := prefixLabelRE.FindStringSubmatch(s); m != nil {
		label := strings.TrimSpace(m[1])
		rest := strings.TrimSpace(m[2])
		low := strings.ToLower(label)
		firstTok := rest
		if sp := strings.IndexAny(firstTok, " \t"); sp >= 0 {
			firstTok = firstTok[:sp]
		}
		firstTok = strings.TrimSuffix(firstTok, ":")
		if low != "http" && low != "https" && low != "ftp" && !strings.Contains(label, ".") && !strings.Contains(label, "://") && looksLikeTarget(firstTok) {
			labelNotes = append(labelNotes, label)
			s = rest
		}
	}
	if idx := strings.LastIndex(s, ": "); idx > 0 {
		left := strings.TrimSpace(s[:idx])
		right := strings.TrimSpace(s[idx+2:])
		if left != "" && right != "" && !strings.ContainsAny(left, " \t") && !looksLikeTarget(right) {
			labelNotes = append(labelNotes, right)
			s = left
		}
	}
	return s, joinNotes(labelNotes...), parenNote
}

func convertScopeEntries(items []scopeEntryJSON, offersBounty bool) []platform.ScopeEntry {
	entries := make([]platform.ScopeEntry, 0, len(items))
	seen := make(map[string]bool, len(items))

	add := func(e platform.ScopeEntry) {
		key := fmt.Sprintf("%t|%s|%s", e.InScope, e.AssetType, strings.ToLower(strings.TrimSpace(e.Identifier)))
		if e.Identifier == "" || seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, e)
	}

	for _, item := range items {
		cleaned, prefixNote, parenNote := cleanScopePattern(item.Pattern)
		if cleaned == "" {
			continue
		}
		inScope := item.InScope
		if strings.EqualFold(cleaned, "not in scope") || strings.EqualFold(cleaned, "out of scope") {
			inScope = false
		}
		instr := joinNotes(prefixNote, parenNote, item.Description, item.Instructions)
		assetType := normalizeAssetTypeWithHint(item.Kind, cleaned, prefixNote, parenNote)
		eligible := inScope && offersBounty

		targets := scope.Targets(assetType, cleaned)
		if len(targets) > 0 {
			for i, t := range targets {
				entryType := t.Kind
				if assetType == scope.AssetAPI && (t.Kind == scope.KindDomain || t.Kind == scope.KindURL) {
					entryType = scope.AssetAPI
				}
				pid := item.ScopeEntryID
				if i > 0 && pid != "" {
					pid = fmt.Sprintf("%s#%d", pid, i+1)
				}
				add(platform.ScopeEntry{
					PlatformID:        pid,
					InScope:           inScope,
					AssetType:         entryType,
					PlatformAssetType: strings.TrimSpace(item.Kind),
					Identifier:        t.Value,
					BountyEligible:    eligible,
					Instruction:       instr,
				})
			}
			continue
		}

		if inScope && !looksLikeTarget(cleaned) && len(cleaned) <= 50 {
			if extracted := extractStructuredDescTargets(item.Kind, item.Description, item.Instructions); len(extracted) > 0 {
				for i, ex := range extracted {
					entryType := ex.target.Kind
					if ex.assetType == scope.AssetAPI && (ex.target.Kind == scope.KindDomain || ex.target.Kind == scope.KindURL) {
						entryType = scope.AssetAPI
					}
					pid := item.ScopeEntryID
					if i > 0 && pid != "" {
						pid = fmt.Sprintf("%s#%d", pid, i+1)
					}
					add(platform.ScopeEntry{
						PlatformID:        pid,
						InScope:           inScope,
						AssetType:         entryType,
						PlatformAssetType: strings.TrimSpace(item.Kind),
						Identifier:        ex.target.Value,
						BountyEligible:    eligible,
						Instruction:       joinNotes(cleaned, ex.note, instr),
					})
				}
				continue
			}
		}

		add(platform.ScopeEntry{
			PlatformID:        item.ScopeEntryID,
			InScope:           inScope,
			AssetType:         assetType,
			PlatformAssetType: strings.TrimSpace(item.Kind),
			Identifier:        cleaned,
			BountyEligible:    eligible,
			Instruction:       instr,
		})
	}
	return entries
}

var (
	descBulletRE        = regexp.MustCompile(`^\s*[-*•]\s+(.+)$`)
	descStandaloneURLRE = regexp.MustCompile(`^\s*(https?://[^\s<>"]+)\s*$`)
	descLabeledURLRE    = regexp.MustCompile(`(?im)^\s*(?:Launch\s+URL|Server|Target\s+URL|Base\s+URL|Endpoint|URL)\s*[-:]\s*(https?://[^\s<>"]+)`)
	iosAppIDRE          = regexp.MustCompile(`(^|/)id\d{6,}$`)
	javaPkgIDRE         = regexp.MustCompile(`^[a-z]{2,6}\.[a-z0-9_]+(\.[a-z0-9_]+)+$`)
)

type extractedDescTarget struct {
	assetType string
	target    scope.Target
	note      string
}

func extractStructuredDescTargets(kind, desc, instructions string) []extractedDescTarget {
	text := strings.TrimSpace(strings.Join([]string{desc, instructions}, "\n"))
	if text == "" {
		return nil
	}
	var out []extractedDescTarget
	appendCand := func(rawCand string) {
		cand, bPrefix, bParen := cleanScopePattern(rawCand)
		if !looksLikeTarget(cand) {
			return
		}
		candType := normalizeAssetTypeWithHint(kind, cand, bPrefix, bParen)
		targets := scope.Targets(candType, cand)
		if len(targets) == 0 {
			return
		}
		note := joinNotes(bPrefix, bParen)
		for _, t := range targets {
			out = append(out, extractedDescTarget{
				assetType: candType,
				target:    t,
				note:      note,
			})
		}
	}

	for _, line := range strings.Split(text, "\n") {
		switch {
		case descBulletRE.MatchString(line):
			m := descBulletRE.FindStringSubmatch(line)
			appendCand(m[1])
		case descStandaloneURLRE.MatchString(line):
			m := descStandaloneURLRE.FindStringSubmatch(line)
			appendCand(m[1])
		case descLabeledURLRE.MatchString(line):
			m := descLabeledURLRE.FindStringSubmatch(line)
			appendCand(m[1])
		}
	}
	return out
}

func joinNotes(notes ...string) string {
	var out []string
	for _, n := range notes {
		n = strings.TrimSpace(n)
		if n == "" || slices.Contains(out, n) {
			continue
		}
		out = append(out, n)
	}
	return strings.Join(out, " — ")
}

func normalizeAssetType(kind, ident string) string {
	return normalizeAssetTypeWithHint(kind, ident, "", "")
}

func normalizeAssetTypeWithHint(kind, ident, prefixNote, parenNote string) string {
	low := strings.ToLower(strings.TrimSpace(kind))
	switch low {
	case "api":
		return scope.AssetAPI
	case "android":
		return scope.AssetAndroid
	case "ios":
		return scope.AssetIOS
	case "mobile":
		lowIdent := strings.ToLower(strings.TrimSpace(ident))
		hint := strings.ToLower(joinNotes(prefixNote, parenNote))
		switch {
		case strings.Contains(lowIdent, "apple.com") || strings.Contains(lowIdent, "ios") ||
			strings.Contains(hint, "apple app") || strings.Contains(hint, "ios") || strings.Contains(hint, "app store") ||
			iosAppIDRE.MatchString(lowIdent):
			return scope.AssetIOS
		case strings.Contains(lowIdent, "play.google") || strings.Contains(lowIdent, "android") ||
			strings.Contains(hint, "android") || strings.Contains(hint, "google play") ||
			isReversedJavaPackageID(lowIdent):
			return scope.AssetAndroid
		case scope.WebType(ident) != scope.AssetOther:
			return scope.WebType(ident)
		default:
			return scope.AssetOther
		}
	case "ip", "cidr", "ip_range", "network":
		if _, err := netip.ParsePrefix(ident); err == nil {
			return scope.AssetCIDR
		}
		if _, err := netip.ParseAddr(ident); err == nil {
			return scope.AssetIP
		}
		return scope.AssetIP
	case "source_code", "source code", "code", "repository", "github":
		return scope.AssetSourceCode
	case "hardware", "iot":
		return scope.AssetHardware
	case "executable", "desktop", "windows", "macos", "client":
		return scope.AssetExecutable
	case "smart_contract", "blockchain":
		return scope.AssetSmartContract
	case "ai", "ai_model":
		return scope.AssetAIModel
	case "web", "website", "domain", "url", "":
		if _, err := netip.ParsePrefix(ident); err == nil {
			return scope.AssetCIDR
		}
		if _, err := netip.ParseAddr(ident); err == nil {
			return scope.AssetIP
		}
		if (low == "web" || low == "website" || low == "") &&
			!strings.Contains(ident, "://") && !strings.Contains(ident, ".") && !strings.Contains(ident, "*") {
			return scope.AssetOther
		}
		return scope.WebType(ident)
	default:
		if _, err := netip.ParsePrefix(ident); err == nil {
			return scope.AssetCIDR
		}
		if _, err := netip.ParseAddr(ident); err == nil {
			return scope.AssetIP
		}
		return scope.WebType(ident)
	}
}

func isReversedJavaPackageID(lowIdent string) bool {
	if !javaPkgIDRE.MatchString(lowIdent) {
		return false
	}
	root, _, ok := strings.Cut(lowIdent, ".")
	if !ok {
		return false
	}
	switch root {
	case "www", "api", "my", "dev", "app", "web", "m", "mobile", "mail", "smtp", "imap", "vpn",
		"cdn", "sso", "auth", "login", "portal", "admin", "test", "stage", "staging", "prod",
		"beta", "demo", "docs", "shop", "store", "blog", "id", "it", "is", "in", "to", "by",
		"on", "or", "as", "am", "an", "if", "of", "so", "up", "no", "do", "go":
		return false
	}
	ps, icann := publicsuffix.PublicSuffix(root)
	return icann && ps == root
}

func buildScopeDetail(d engagementDetailJSON, auth bool) platform.ScopeDetail {
	rewards := buildRewardRows(d.Bounty)
	state := ""
	if strings.TrimSpace(d.Status) != "" {
		state = mapProgramState(d.Status)
	}
	return platform.ScopeDetail{
		Policy:       buildPolicy(d),
		Rewards:      rewards,
		Requirements: buildRequirements(d, auth),
		Facts:        buildFacts(d, rewards),
		State:        state,
	}
}

func buildPolicy(d engagementDetailJSON) string {
	var parts []string
	addText := func(heading, body string) {
		body = strings.TrimSpace(body)
		if body == "" {
			return
		}
		if heading != "" {
			parts = append(parts, heading+"\n\n"+body)
			return
		}
		parts = append(parts, body)
	}
	addBullets := func(heading, intro string, items []string) {
		var bullets []string
		for _, it := range items {
			if it = strings.TrimSpace(it); it != "" {
				bullets = append(bullets, "- "+it)
			}
		}
		intro = strings.TrimSpace(intro)
		if intro == "" && len(bullets) == 0 {
			return
		}
		var sec []string
		if intro != "" {
			sec = append(sec, intro)
		}
		if len(bullets) > 0 {
			sec = append(sec, strings.Join(bullets, "\n"))
		}
		parts = append(parts, heading+"\n\n"+strings.Join(sec, "\n\n"))
	}

	summary := firstNonEmpty(d.Program.Summary, d.Summary)
	addText("", summary)
	addText("## Scope Notes", d.Program.ScopeNotes)
	addText("## Rules", d.Program.RulesText)
	addBullets("## Testing Allowed", "", d.Program.TestingAllowed)
	addBullets("## Testing Disallowed", "", d.Program.TestingDisallowed)
	addBullets("## Qualified Vulnerabilities", d.Program.QualifiedText, d.Program.QualifiedVulns)
	addBullets("## Non-Qualified Vulnerabilities", d.Program.NonQualifiedText, d.Program.NonQualifiedVulns)
	addBullets("## Procedure", "", d.Program.Procedure)
	addText("## Access Data & Test Accounts", string(d.Program.AccessData))
	addText("## Notes", d.Program.Notes)
	addText("## Safe Harbor", d.Program.SafeHarbor)
	for _, sec := range d.Program.ExtraSections {
		if h := strings.TrimSpace(sec.Heading); h != "" {
			addText("## "+h, sec.Body)
		}
	}

	return strings.Join(parts, "\n\n")
}

func buildRewardRows(entries []bountyEntryJSON) []platform.RewardRow {
	if len(entries) == 0 {
		return nil
	}
	row := platform.RewardRow{Scope: "Default"}
	hasAny := false
	for _, b := range entries {
		rng := makeRewardRange(b.Min, b.Max)
		if rng.Max <= 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(b.Severity)) {
		case "low":
			row.Low = rng
			hasAny = true
		case "medium":
			row.Medium = rng
			hasAny = true
		case "high":
			row.High = rng
			hasAny = true
		case "critical":
			row.Critical = rng
			hasAny = true
		}
	}
	if !hasAny {
		return nil
	}
	return []platform.RewardRow{row}
}

func makeRewardRange(lo, hi float64) platform.RewardRange {
	if hi <= 0 && lo > 0 {
		return platform.RewardRange{Max: lo}
	}
	if hi <= 0 {
		return platform.RewardRange{}
	}
	if lo > 0 && lo < hi {
		return platform.RewardRange{Min: lo, Max: hi}
	}
	return platform.RewardRange{Max: hi}
}

func buildRequirements(d engagementDetailJSON, auth bool) *platform.Requirements {
	accessible := !d.Locked || d.BriefingAccessible
	req := &platform.Requirements{
		Terms: d.NDARequired || accessible,
	}
	if req.Terms && (auth || d.rulesStateKnown) {
		v := d.RulesAccepted
		req.TermsAccepted = &v
	}
	switch strings.ToLower(strings.TrimSpace(d.RequiredVerificationLevel)) {
	case "identity":
		req.IDVerified = true
	case "background_check":
		req.IDVerified = true
		req.Cleared = true
	}
	return req
}

func buildFacts(d engagementDetailJSON, rewards []platform.RewardRow) *platform.Facts {
	var f platform.Facts
	has := false

	if strings.TrimSpace(d.Program.SafeHarbor) != "" {
		f.SafeHarbor = "full"
		has = true
	}
	if len(rewards) > 0 {
		yes := true
		f.OffersBounty = &yes
		has = true
	} else if strings.EqualFold(strings.TrimSpace(d.Kind), "vdp") {
		no := false
		f.OffersBounty = &no
		has = true
	}
	if st := parseTime(d.StartsOn); st != nil {
		f.StartedAt = st
		has = true
	}
	if !has {
		return nil
	}
	return &f
}
