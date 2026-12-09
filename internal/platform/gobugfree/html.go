package gobugfree

import (
	"bytes"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// parseEngagementHTML parses a GObugfree SSR engagement detail page (public or
// authenticated) into engagementDetailJSON.
func parseEngagementHTML(body []byte) (engagementDetailJSON, error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return engagementDetailJSON{}, fmt.Errorf("gobugfree: parse HTML: %w", err)
	}

	var d engagementDetailJSON
	var extraSummary string
	var sawRulesAcceptForm bool

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "noscript", "svg", "template":
				return
			case "form":
				if action, ok := attrValue(n, "action"); ok && isRulesAcceptAction(action) {
					sawRulesAcceptForm = true
				}
			case "body":
				if pe, ok := attrValue(n, "data-public-engagement"); ok {
					if org, slug, ok2 := strings.Cut(strings.TrimSpace(pe), "/"); ok2 {
						d.OrgSlug = firstNonEmpty(d.OrgSlug, org)
						d.Slug = firstNonEmpty(d.Slug, slug)
					}
				}
			}

			// Locked / gate detection.
			if hasAttr(n, "data-public-locked") {
				d.Locked = true
			}
			if n.Data == "h2" {
				h := strings.ToLower(collapseSpaces(inlineText(n)))
				if h == "sign in to request access" || h == "by invitation only" {
					d.Locked = true
				}
			}

			// Hero metadata.
			if hasClass(n, "gbf-program-hero-title") && d.Title == "" {
				d.Title = collapseSpaces(inlineText(n))
			}
			if n.Data == "h1" && d.Title == "" && hasClass(n, "sr-only") {
				d.Title = collapseSpaces(inlineText(n))
			}
			if hasClass(n, "gbf-program-hero-logo") && d.OrgName == "" {
				if alt, ok := attrValue(n, "alt"); ok {
					d.OrgName = strings.TrimSpace(alt)
				}
			}
			if hasClass(n, "gbf-badge") && !hasClass(n, "gbf-program-hero-badge") && d.Status == "" {
				if st := parseHTMLStatusBadge(collapseSpaces(inlineText(n))); st != "" {
					d.Status = st
				}
			}
			if lvl, ok := attrValue(n, "data-level-tag"); ok {
				if norm := normalizeVerificationLevel(lvl); norm != "" && d.RequiredVerificationLevel == "" {
					d.RequiredVerificationLevel = norm
				}
			}
			if hasClass(n, "gbf-program-hero-tag") && !hasAttr(n, "data-level-tag") && d.Kind == "" {
				switch strings.ToLower(collapseSpaces(inlineText(n))) {
				case "bug bounty":
					d.Kind = "bug_bounty"
				case "vdp", "vulnerability disclosure program":
					d.Kind = "vdp"
				}
			}
			if hasAttr(n, "data-program-about") {
				if txt := extractProse(n); txt != "" {
					d.OrgAbout = firstNonEmpty(d.OrgAbout, txt)
				}
				return
			}
			if hasClass(n, "gbf-program-hero-summary") && !hasAttr(n, "data-program-about") {
				if txt := extractProse(n); txt != "" {
					extraSummary = firstNonEmpty(extraSummary, txt)
				}
				return
			}

			// Structured program sections.
			if hasAttr(n, "data-program-scope") {
				parseScopeSection(n, &d)
				return
			}
			if hasAttr(n, "data-program-rules") {
				parseRulesSection(n, &d)
				return
			}
			if hasAttr(n, "data-program-qualified") {
				txt, items := parseVulnBlock(n)
				d.Program.QualifiedText = firstNonEmpty(d.Program.QualifiedText, txt)
				if len(d.Program.QualifiedVulns) == 0 && len(items) > 0 {
					d.Program.QualifiedVulns = items
				}
				return
			}
			if hasAttr(n, "data-program-non-qualified") {
				txt, items := parseVulnBlock(n)
				d.Program.NonQualifiedText = firstNonEmpty(d.Program.NonQualifiedText, txt)
				if len(d.Program.NonQualifiedVulns) == 0 && len(items) > 0 {
					d.Program.NonQualifiedVulns = items
				}
				return
			}
			if curAttr, ok := attrValue(n, "data-bounty-table"); ok {
				if tiers := parseBountyTable(n, curAttr); len(tiers) > 0 && len(d.Bounty) == 0 {
					d.Bounty = tiers
				}
				return
			}
			if hasAttr(n, "data-program-notes") {
				if txt := extractSectionBodyText(n); txt != "" {
					d.Program.Notes = firstNonEmpty(d.Program.Notes, txt)
				}
				return
			}
			if hasAnyAttr(n, "data-program-access", "data-program-access-data", "data-program-test-accounts", "data-program-credentials") {
				if txt := extractSectionBodyText(n); txt != "" {
					d.Program.AccessData = flexibleText(firstNonEmpty(string(d.Program.AccessData), txt))
				}
				return
			}

			// Heading-identified sections without data-* attributes.
			if n.Data == "section" && !hasHandledDescendant(n) {
				h2 := firstH2Text(n)
				lowH2 := strings.ToLower(h2)
				switch {
				case lowH2 == "how it works":
					if items := collectListItems(n); len(items) > 0 && len(d.Program.Procedure) == 0 {
						d.Program.Procedure = items
					} else if txt := extractSectionBodyText(n); txt != "" {
						d.Program.Notes = firstNonEmpty(d.Program.Notes, txt)
					}
					return
				case lowH2 == "legal safe harbor" || lowH2 == "safe harbor":
					if txt := extractSectionBodyText(n); txt != "" {
						d.Program.SafeHarbor = firstNonEmpty(d.Program.SafeHarbor, txt)
					}
					return
				case lowH2 == "additional information":
					if txt := extractSectionBodyText(n); txt != "" {
						d.Program.Notes = firstNonEmpty(d.Program.Notes, txt)
					}
					return
				case isAccessDataHeading(lowH2):
					if txt := extractSectionBodyText(n); txt != "" {
						d.Program.AccessData = flexibleText(firstNonEmpty(string(d.Program.AccessData), txt))
					}
					return
				default:
					if h2 != "" && !isIgnoredExtraHeading(lowH2) {
						if txt := extractSectionBodyText(n); txt != "" {
							appendExtraSections(&d.Program.ExtraSections, []extraSectionJSON{{Heading: h2, Body: txt}})
						}
						return
					}
				}
			}
			if (n.Data == "div" || n.Data == "article") && !hasHandledDescendant(n) {
				if h2 := directOrLeadingH2Text(n); isAccessDataHeading(strings.ToLower(h2)) {
					if txt := extractSectionBodyText(n); txt != "" {
						d.Program.AccessData = flexibleText(firstNonEmpty(string(d.Program.AccessData), txt))
					}
					return
				}
			}
		}

		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	if extraSummary != "" {
		d.Summary = firstNonEmpty(d.Summary, extraSummary)
	}
	if d.Summary == "" && d.OrgAbout != "" {
		d.Summary = d.OrgAbout
	}
	switch {
	case sawRulesAcceptForm:
		d.RulesAccepted = false
		d.rulesStateKnown = true
	case htmlSaysRulesAccepted(doc):
		d.RulesAccepted = true
		d.rulesStateKnown = true
	}
	return d, nil
}

func isRulesAcceptAction(action string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(action)), "/rules/accept")
}

func htmlSaysRulesAccepted(doc *html.Node) bool {
	return strings.Contains(strings.ToLower(collapseSpaces(inlineText(doc))), "accepted the rules of engagement")
}

func parseRulesAcceptForm(body []byte) (action, csrfToken string, hiddenFields url.Values, hasForm, alreadyAccepted bool, err error) {
	doc, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return "", "", nil, false, false, fmt.Errorf("parse HTML: %w", err)
	}
	alreadyAccepted = htmlSaysRulesAccepted(doc)

	var metaCSRF string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "noscript", "svg", "template":
				return
			case "meta":
				if metaCSRF == "" {
					if name, ok := attrValue(n, "name"); ok {
						nLower := strings.ToLower(strings.TrimSpace(name))
						if nLower == "csrf-token" || nLower == "csrf_token" {
							if content, ok := attrValue(n, "content"); ok {
								metaCSRF = strings.TrimSpace(content)
							}
						}
					}
				}
			case "form":
				if !hasForm {
					if act, ok := attrValue(n, "action"); ok && isRulesAcceptAction(act) {
						hasForm = true
						action = strings.TrimSpace(act)
						csrfToken, hiddenFields = findRulesFormInputs(n)
						return
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if csrfToken == "" && metaCSRF != "" {
		csrfToken = metaCSRF
	}
	return action, csrfToken, hiddenFields, hasForm, alreadyAccepted, nil
}

func isCSRFFieldName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "csrf_token", "_csrf", "csrftoken", "_token":
		return true
	default:
		return false
	}
}

func findRulesFormInputs(form *html.Node) (string, url.Values) {
	var tok string
	hidden := url.Values{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "script", "style", "noscript", "svg", "template":
				return
			case "input":
				name, ok := attrValue(n, "name")
				if !ok {
					break
				}
				name = strings.TrimSpace(name)
				if name == "" {
					break
				}
				val, _ := attrValue(n, "value")
				typ, _ := attrValue(n, "type")
				isCSRF := isCSRFFieldName(name)
				if isCSRF && tok == "" {
					tok = strings.TrimSpace(val)
				}
				if strings.EqualFold(strings.TrimSpace(typ), "hidden") || isCSRF {
					hidden.Set(name, val)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return tok, hidden
}

func parseHTMLStatusBadge(text string) string {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "active", "open":
		return "active"
	case "paused":
		return "paused"
	case "closed", "ended", "archived":
		return "closed"
	default:
		return ""
	}
}

func normalizeVerificationLevel(lvl string) string {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "identity":
		return "identity"
	case "background", "background_check":
		return "background_check"
	default:
		return strings.ToLower(strings.TrimSpace(lvl))
	}
}

func parseScopeSection(sec *html.Node, d *engagementDetailJSON) {
	inScope := true
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if hasAttr(n, "data-program-scope-notes") {
			if txt := extractProse(n); txt != "" {
				d.Program.ScopeNotes = firstNonEmpty(d.Program.ScopeNotes, txt)
			}
			return
		}
		if n.Data == "h3" {
			h := strings.ToLower(collapseSpaces(inlineText(n)))
			switch {
			case strings.Contains(h, "out of scope") || strings.Contains(h, "not in scope"):
				inScope = false
			case strings.Contains(h, "in scope"):
				inScope = true
			}
			return
		}
		if rawPattern, ok := attrValue(n, "data-scope-asset"); ok {
			entry := parseScopeAssetNode(n, rawPattern, inScope)
			if entry.Pattern != "" {
				d.Scope = append(d.Scope, entry)
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(sec)
}

func parseScopeAssetNode(asset *html.Node, attrPattern string, inScope bool) scopeEntryJSON {
	pattern := strings.TrimSpace(attrPattern)
	var kind, desc, titleFallback string

	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if hasAttr(n, "data-scope-asset-description") {
			if desc == "" {
				desc = extractProse(n)
			}
			return
		}
		if hasClass(n, "gbf-tag") {
			if kind == "" {
				kind = collapseSpaces(inlineText(n))
			}
			return
		}
		if titleFallback == "" && (n.Data == "h4" || n.Data == "h3" || (n.Data == "span" && !hasDescendantClass(n, "gbf-tag"))) {
			if t := collapseSpaces(inlineText(n)); t != "" {
				titleFallback = t
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	for c := asset.FirstChild; c != nil; c = c.NextSibling {
		walk(c)
	}
	if pattern == "" {
		pattern = titleFallback
	}
	return scopeEntryJSON{
		Pattern:     pattern,
		Kind:        kind,
		InScope:     inScope,
		Description: desc,
	}
}

func parseRulesSection(sec *html.Node, d *engagementDetailJSON) {
	if rulesNode := findAttr(sec, "data-program-rules-text"); rulesNode != nil {
		d.Program.RulesText = firstNonEmpty(d.Program.RulesText, extractProse(rulesNode))
	} else {
		var proseParts []string
		for c := sec.FirstChild; c != nil; c = c.NextSibling {
			if c.Type != html.ElementNode || c.Data == "h2" || c.Data == "ul" || c.Data == "ol" {
				continue
			}
			if t := extractProse(c); t != "" {
				proseParts = append(proseParts, t)
			}
		}
		if len(proseParts) > 0 {
			d.Program.RulesText = firstNonEmpty(d.Program.RulesText, strings.Join(proseParts, "\n\n"))
		}
	}

	var collectRules func(*html.Node)
	collectRules = func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "li" {
			text := collapseSpaces(inlineText(n))
			if text == "" {
				return
			}
			if isAllowedRuleLI(n) {
				d.Program.TestingAllowed = append(d.Program.TestingAllowed, text)
			} else {
				d.Program.TestingDisallowed = append(d.Program.TestingDisallowed, text)
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			collectRules(c)
		}
	}
	collectRules(sec)
}

func isAllowedRuleLI(li *html.Node) bool {
	var sawCheck, sawX bool
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "svg" {
			label, _ := attrValue(n, "aria-label")
			src, _ := attrValue(n, "data-src")
			lowLabel := strings.ToLower(strings.TrimSpace(label))
			lowSrc := strings.ToLower(strings.TrimSpace(src))
			switch {
			case lowLabel == "x" || strings.Contains(lowSrc, "/x."):
				sawX = true
			case strings.Contains(lowLabel, "check") || strings.Contains(lowSrc, "/check"):
				sawCheck = true
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(li)
	return sawCheck && !sawX
}

func parseVulnBlock(block *html.Node) (intro string, items []string) {
	var introParts []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		switch n.Data {
		case "h3", "h2":
			return
		case "ul", "ol":
			items = append(items, collectListItems(n)...)
			return
		}
		if hasAttr(n, "data-prose") || n.Data == "p" {
			if t := extractProse(n); t != "" {
				introParts = append(introParts, t)
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	for c := block.FirstChild; c != nil; c = c.NextSibling {
		walk(c)
	}
	return strings.Join(introParts, "\n\n"), items
}

func parseBountyTable(container *html.Node, attrCurrency string) []bountyEntryJSON {
	defaultCur := strings.ToUpper(strings.TrimSpace(attrCurrency))
	table := findClass(container, "gbf-table")
	if table == nil {
		table = findTag(container, "table")
	}
	if table == nil {
		return nil
	}

	rewardCol := -1
	if thead := findTag(table, "thead"); thead != nil {
		var ths []*html.Node
		collectTag(thead, "th", &ths)
		for i, th := range ths {
			h := strings.ToLower(collapseSpaces(inlineText(th)))
			if strings.Contains(h, "reward") || strings.Contains(h, "bounty") || strings.Contains(h, "amount") || strings.Contains(h, "payout") {
				rewardCol = i
				break
			}
		}
	}

	var rows []*html.Node
	if tbody := findTag(table, "tbody"); tbody != nil {
		collectTag(tbody, "tr", &rows)
	} else {
		collectTag(table, "tr", &rows)
	}

	var out []bountyEntryJSON
	for _, tr := range rows {
		var tds []*html.Node
		for c := tr.FirstChild; c != nil; c = c.NextSibling {
			if c.Type == html.ElementNode && c.Data == "td" {
				tds = append(tds, c)
			}
		}
		if len(tds) == 0 {
			continue
		}

		sev := ""
		if sevNode := findClass(tr, "gbf-severity"); sevNode != nil {
			sev = parseBountySeverity(collapseSpaces(inlineText(sevNode)))
		}
		if sev == "" {
			sev = parseBountySeverity(collapseSpaces(inlineText(tds[0])))
		}
		if sev == "" {
			continue
		}

		colIdx := rewardCol
		if colIdx < 0 || colIdx >= len(tds) {
			colIdx = len(tds) - 1
		}
		rewardText := collapseSpaces(inlineText(tds[colIdx]))
		if rewardText == "" {
			continue
		}

		lo, hi, cur := parseBountyReward(rewardText, defaultCur)
		if lo <= 0 && hi <= 0 {
			continue
		}
		out = append(out, bountyEntryJSON{
			Severity: sev,
			Min:      lo,
			Max:      hi,
			Currency: cur,
			Text:     rewardText,
		})
	}
	return out
}

func parseBountySeverity(s string) string {
	low := strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.Contains(low, "critical"):
		return "critical"
	case strings.Contains(low, "high"):
		return "high"
	case strings.Contains(low, "medium"):
		return "medium"
	case strings.Contains(low, "low"):
		return "low"
	default:
		return ""
	}
}

var (
	bountyCurrencyCodeRE = regexp.MustCompile(`(?i)\b(CHF|USD|EUR|GBP)\b`)
	bountyNumberRE       = regexp.MustCompile(`\d[\d,'’\s]*(?:\.\d+)?[kK]?`)
)

func parseBountyReward(text, defaultCurrency string) (lo, hi float64, currency string) {
	currency = strings.ToUpper(strings.TrimSpace(defaultCurrency))
	if m := bountyCurrencyCodeRE.FindStringSubmatch(text); m != nil {
		currency = strings.ToUpper(m[1])
	} else {
		switch {
		case strings.Contains(text, "$"):
			currency = "USD"
		case strings.Contains(text, "€"):
			currency = "EUR"
		case strings.Contains(text, "£"):
			currency = "GBP"
		}
	}

	rawNums := bountyNumberRE.FindAllString(text, -1)
	var nums []float64
	for _, rn := range rawNums {
		if v, ok := parseBountyAmount(rn); ok && v > 0 {
			nums = append(nums, v)
		}
	}
	switch len(nums) {
	case 0:
		return 0, 0, currency
	case 1:
		if strings.Contains(text, "+") {
			return nums[0], 0, currency
		}
		return 0, nums[0], currency
	default:
		a, b := nums[0], nums[1]
		if a > b {
			a, b = b, a
		}
		return a, b, currency
	}
}

func parseBountyAmount(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	mult := 1.0
	if strings.HasSuffix(s, "k") || strings.HasSuffix(s, "K") {
		mult = 1000
		s = strings.TrimSpace(s[:len(s)-1])
	}
	s = strings.NewReplacer(",", "", "'", "", "’", "", " ", "", "\u00a0", "").Replace(s)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v * mult, true
}

func isAccessDataHeading(low string) bool {
	switch strings.TrimSpace(low) {
	case "access data and test accounts", "access data & test accounts",
		"access data", "test accounts", "test credentials", "credentials":
		return true
	default:
		return false
	}
}

func isIgnoredExtraHeading(low string) bool {
	switch strings.TrimSpace(low) {
	case "sign in to request access", "by invitation only",
		"about", "scope", "in scope", "out of scope",
		"rules", "rules of engagement",
		"bounty", "bounties", "bounty table", "rewards",
		"leaderboard", "hall of fame", "activity", "recent activity",
		"qualified vulnerabilities", "non-qualified vulnerabilities":
		return true
	default:
		return false
	}
}

func hasHandledDescendant(n *html.Node) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		if hasAnyAttr(c,
			"data-program-about",
			"data-program-scope",
			"data-program-rules",
			"data-program-qualified",
			"data-program-non-qualified",
			"data-program-notes",
			"data-program-access",
			"data-program-access-data",
			"data-program-test-accounts",
			"data-program-credentials",
			"data-bounty-table",
			"data-public-locked",
		) || hasHandledDescendant(c) {
			return true
		}
	}
	return false
}

func directOrLeadingH2Node(n *html.Node) *html.Node {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && c.Data == "h2" {
			return c
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		if c.Data != "header" && c.Data != "div" {
			return nil
		}
		if hasBlockBodyDescendant(c) {
			return nil
		}
		for gc := c.FirstChild; gc != nil; gc = gc.NextSibling {
			if gc.Type == html.ElementNode && gc.Data == "h2" {
				return gc
			}
		}
		return nil
	}
	return nil
}

func directOrLeadingH2Text(n *html.Node) string {
	h2 := directOrLeadingH2Node(n)
	if h2 == nil {
		return ""
	}
	return collapseSpaces(inlineText(h2))
}

func hasBlockBodyDescendant(n *html.Node) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		switch c.Data {
		case "p", "pre", "ul", "ol", "table", "section", "article", "dl":
			return true
		}
		if hasBlockBodyDescendant(c) {
			return true
		}
	}
	return false
}

func containsNode(root, target *html.Node) bool {
	if root == target {
		return true
	}
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if containsNode(c, target) {
			return true
		}
	}
	return false
}

func extractSectionBodyText(sec *html.Node) string {
	leadingH2 := directOrLeadingH2Node(sec)
	var parts []string
	for c := sec.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && c.Data == "h2" {
			continue
		}
		if leadingH2 != nil && containsNode(c, leadingH2) {
			if t := extractProseSkipping(c, leadingH2); t != "" {
				parts = append(parts, t)
			}
			continue
		}
		if t := extractProse(c); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n\n")
}

func collectListItems(root *html.Node) []string {
	var items []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		if n.Data == "li" {
			if t := collapseSpaces(inlineText(n)); t != "" {
				items = append(items, t)
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return items
}

func firstH2Text(sec *html.Node) string {
	h2 := findTag(sec, "h2")
	if h2 == nil {
		return ""
	}
	return collapseSpaces(inlineText(h2))
}

func inlineText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			return
		}
		if cur.Type == html.ElementNode {
			switch cur.Data {
			case "script", "style", "noscript", "svg", "template":
				return
			case "br":
				b.WriteByte(' ')
				return
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}

func extractProse(root *html.Node) string {
	return extractProseSkipping(root, nil)
}

func extractProseSkipping(root, skip *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if skip != nil && n == skip {
			return
		}
		if n.Type == html.TextNode {
			txt := normalizeTextRun(n.Data)
			if txt != "" {
				if strings.HasPrefix(txt, " ") {
					cur := b.String()
					if cur == "" || strings.HasSuffix(cur, " ") || strings.HasSuffix(cur, "\n") {
						txt = txt[1:]
					}
				}
				if txt != "" {
					b.WriteString(txt)
				}
			}
			return
		}
		if n.Type != html.ElementNode {
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			return
		}
		switch n.Data {
		case "script", "style", "noscript", "svg", "template":
			return
		case "br":
			b.WriteByte('\n')
			return
		case "pre":
			if code := preText(n); code != "" {
				if b.Len() > 0 {
					ensureBlankLine(&b)
				}
				fence := "```"
				if strings.Contains(code, "```") {
					fence = "````"
				}
				b.WriteString(fence)
				b.WriteByte('\n')
				b.WriteString(code)
				b.WriteByte('\n')
				b.WriteString(fence)
				ensureBlankLine(&b)
			}
			return
		case "h3", "h4", "h5", "h6":
			if txt := collapseSpaces(inlineText(n)); txt != "" {
				if b.Len() > 0 {
					ensureBlankLine(&b)
				}
				level := int(n.Data[1] - '0')
				b.WriteString(strings.Repeat("#", level))
				b.WriteByte(' ')
				b.WriteString(txt)
				ensureBlankLine(&b)
			}
			return
		case "li":
			if txt := collapseSpaces(inlineText(n)); txt != "" {
				ensureNewline(&b)
				b.WriteString("- ")
				b.WriteString(txt)
				b.WriteByte('\n')
			}
			return
		case "p", "div", "blockquote", "h1", "h2", "ul", "ol", "tr",
			"dl", "dt", "dd", "article", "section", "header", "footer", "table":
			before := b.Len()
			if before > 0 {
				ensureBlankLine(&b)
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
			if b.Len() > before {
				ensureBlankLine(&b)
			}
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(root)
	return cleanProseOutput(b.String())
}

func preText(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
			return
		}
		if cur.Type == html.ElementNode {
			switch cur.Data {
			case "script", "style", "noscript", "svg", "template":
				return
			case "br":
				b.WriteByte('\n')
				return
			}
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	s := strings.ReplaceAll(b.String(), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.Trim(s, "\n")
	s = strings.TrimRight(s, " \t\n")
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return s
}

func normalizeTextRun(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	inSpace := false
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\f' || r == '\v' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func ensureNewline(b *strings.Builder) {
	s := b.String()
	if s == "" || strings.HasSuffix(s, "\n") {
		return
	}
	b.WriteByte('\n')
}

func ensureBlankLine(b *strings.Builder) {
	s := b.String()
	if s == "" || strings.HasSuffix(s, "\n\n") {
		return
	}
	if strings.HasSuffix(s, "\n") {
		b.WriteByte('\n')
		return
	}
	b.WriteString("\n\n")
}

func cleanProseOutput(s string) string {
	lines := strings.Split(s, "\n")
	var out []string
	blanks := 0
	activeFence := ""
	for _, ln := range lines {
		if activeFence != "" {
			if strings.TrimSpace(ln) == activeFence {
				out = append(out, activeFence)
				activeFence = ""
				blanks = 0
				continue
			}
			out = append(out, strings.TrimRight(ln, "\r"))
			continue
		}
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "```") {
			fenceLen := 0
			for fenceLen < len(trimmed) && trimmed[fenceLen] == '`' {
				fenceLen++
			}
			activeFence = trimmed[:fenceLen]
			blanks = 0
			out = append(out, trimmed)
			continue
		}
		if trimmed == "" {
			if len(out) > 0 && blanks == 0 {
				out = append(out, "")
				blanks = 1
			}
			continue
		}
		blanks = 0
		out = append(out, trimmed)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func attrValue(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

func hasAttr(n *html.Node, name string) bool {
	_, ok := attrValue(n, name)
	return ok
}

func hasAnyAttr(n *html.Node, names ...string) bool {
	for _, name := range names {
		if hasAttr(n, name) {
			return true
		}
	}
	return false
}

func hasClass(n *html.Node, class string) bool {
	cls, ok := attrValue(n, "class")
	if !ok {
		return false
	}
	for _, c := range strings.Fields(cls) {
		if c == class {
			return true
		}
	}
	return false
}

func hasDescendantClass(n *html.Node, class string) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode && (hasClass(c, class) || hasDescendantClass(c, class)) {
			return true
		}
	}
	return false
}

func findAttr(root *html.Node, name string) *html.Node {
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		if hasAttr(c, name) {
			return c
		}
		if found := findAttr(c, name); found != nil {
			return found
		}
	}
	return nil
}

func findClass(root *html.Node, class string) *html.Node {
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		if hasClass(c, class) {
			return c
		}
		if found := findClass(c, class); found != nil {
			return found
		}
	}
	return nil
}

func findTag(root *html.Node, tag string) *html.Node {
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		if c.Data == tag {
			return c
		}
		if found := findTag(c, tag); found != nil {
			return found
		}
	}
	return nil
}

func collectTag(root *html.Node, tag string, out *[]*html.Node) {
	for c := root.FirstChild; c != nil; c = c.NextSibling {
		if c.Type != html.ElementNode {
			continue
		}
		if c.Data == tag {
			*out = append(*out, c)
		}
		collectTag(c, tag, out)
	}
}
