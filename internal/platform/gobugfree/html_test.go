package gobugfree

import (
	"strings"
	"testing"

	"github.com/mdpsec/huntdeck/internal/scope"
)

func TestParseEngagementHTML_FullFixture(t *testing.T) {
	d, err := parseEngagementHTML(readFixture(t, "engagement_detail_acme.html"))
	if err != nil {
		t.Fatalf("parseEngagementHTML: %v", err)
	}
	if d.Locked {
		t.Fatal("expected Locked=false")
	}
	if d.OrgSlug != "acme" || d.Slug != "acme-bounty" || d.OrgName != "Acme AG" || d.Title != "Acme Bug Bounty" {
		t.Errorf("unexpected identity fields: %+v", d)
	}
	if d.Kind != "bug_bounty" || d.Status != "active" || d.RequiredVerificationLevel != "identity" {
		t.Errorf("unexpected metadata: kind=%q status=%q verif=%q", d.Kind, d.Status, d.RequiredVerificationLevel)
	}
	if !strings.Contains(d.OrgAbout, "Acme AG develops enterprise cloud software.") {
		t.Errorf("unexpected OrgAbout: %q", d.OrgAbout)
	}
	if len(d.Scope) != 7 {
		t.Fatalf("got %d scope entries, want 7: %+v", len(d.Scope), d.Scope)
	}
	if d.Scope[1].Pattern != "my.dev.example.ch: Portal" || !d.Scope[1].InScope || d.Scope[1].Kind != "Web" {
		t.Errorf("unexpected scope[1]: %+v", d.Scope[1])
	}
	if d.Scope[6].Pattern != "legacy.example.com" || d.Scope[6].InScope {
		t.Errorf("unexpected out-of-scope entry: %+v", d.Scope[6])
	}
	if len(d.Bounty) != 4 {
		t.Fatalf("got %d bounty tiers, want 4", len(d.Bounty))
	}
	if d.Bounty[0].Severity != "critical" || d.Bounty[0].Min != 2000 || d.Bounty[0].Max != 3000 || d.Bounty[0].Currency != "CHF" {
		t.Errorf("unexpected critical bounty: %+v", d.Bounty[0])
	}
	if d.Program.ScopeNotes == "" || d.Program.RulesText == "" || d.Program.SafeHarbor == "" || d.Program.Notes == "" {
		t.Errorf("expected non-empty program text fields: %+v", d.Program)
	}
	if len(d.Program.TestingAllowed) != 1 || len(d.Program.TestingDisallowed) != 2 {
		t.Errorf("unexpected testing rules: allowed=%v disallowed=%v", d.Program.TestingAllowed, d.Program.TestingDisallowed)
	}
	if len(d.Program.QualifiedVulns) != 2 || len(d.Program.NonQualifiedVulns) != 1 || len(d.Program.Procedure) != 2 {
		t.Errorf("unexpected lists: qualified=%v nonQualified=%v procedure=%v",
			d.Program.QualifiedVulns, d.Program.NonQualifiedVulns, d.Program.Procedure)
	}

	detail := buildScopeDetail(d, false)
	if detail.Facts == nil || detail.Facts.SafeHarbor != "full" || detail.Facts.OffersBounty == nil || !*detail.Facts.OffersBounty {
		t.Errorf("unexpected Facts: %+v", detail.Facts)
	}
	if detail.Requirements == nil || !detail.Requirements.IDVerified {
		t.Errorf("unexpected Requirements: %+v", detail.Requirements)
	}
	if len(detail.Rewards) != 1 || detail.Rewards[0].Critical.Max != 3000 || detail.Rewards[0].Low.Min != 100 {
		t.Errorf("unexpected Rewards: %+v", detail.Rewards)
	}
	for _, want := range []string{
		"## Scope Notes",
		"## Rules",
		"## Testing Allowed",
		"## Testing Disallowed",
		"## Qualified Vulnerabilities",
		"## Non-Qualified Vulnerabilities",
		"## Procedure",
		"## Notes",
		"## Safe Harbor",
	} {
		if !strings.Contains(detail.Policy, want) {
			t.Errorf("Policy missing %q", want)
		}
	}

	entries := convertScopeEntries(d.Scope, true)
	byIdent := map[string]struct {
		inScope bool
		typ     string
		instr   string
	}{}
	for _, e := range entries {
		byIdent[e.Identifier] = struct {
			inScope bool
			typ     string
			instr   string
		}{e.InScope, e.AssetType, e.Instruction}
	}
	if got, ok := byIdent["my.dev.example.ch"]; !ok || !got.inScope || got.typ != scope.AssetDomain || !strings.Contains(got.instr, "Portal") {
		t.Errorf("unexpected my.dev.example.ch: %+v ok=%v", got, ok)
	}
	if got, ok := byIdent["example-bank/id655514846"]; !ok || !got.inScope || got.typ != scope.AssetIOS || !strings.Contains(got.instr, "Apple app") {
		t.Errorf("unexpected example-bank/id655514846: %+v ok=%v", got, ok)
	}
	if got, ok := byIdent["https://example.ch:8443/api"]; !ok || !got.inScope || got.typ != scope.AssetAPI {
		t.Errorf("unexpected https://example.ch:8443/api: %+v ok=%v", got, ok)
	}
	if got, ok := byIdent["legacy.example.com"]; !ok || got.inScope {
		t.Errorf("expected out-of-scope legacy.example.com, got %+v ok=%v", got, ok)
	}
}

func TestParseEngagementHTML_Locked(t *testing.T) {
	d, err := parseEngagementHTML(readFixture(t, "engagement_detail_locked.html"))
	if err != nil {
		t.Fatalf("parseEngagementHTML locked: %v", err)
	}
	if !d.Locked {
		t.Fatal("expected Locked=true for locked fixture")
	}

	inviteHTML := `<!doctype html><html><body><main><h2>By invitation only</h2></main></body></html>`
	d2, err := parseEngagementHTML([]byte(inviteHTML))
	if err != nil {
		t.Fatalf("parseEngagementHTML invite: %v", err)
	}
	if !d2.Locked {
		t.Fatal("expected Locked=true for By invitation only heading")
	}
}

func TestParseEngagementHTML_BountyVariantsAndEdgeCases(t *testing.T) {
	raw := `<!doctype html><html><body>
	<div class="gbf-program-hero">
		<div class="gbf-program-hero-titles">
			<h2 class="gbf-program-hero-title">Sample VDP</h2>
			<span class="gbf-badge">Paused</span>
		</div>
		<div class="gbf-program-hero-tags">
			<span class="gbf-program-hero-tag">VDP</span>
			<span class="gbf-program-hero-tag" data-level-tag="background">Requires: Background check</span>
		</div>
	</div>
	<section data-program-scope>
		<div>
			<h3>In Scope</h3>
			<div data-scope-asset="">
				<div><span class="gbf-tag">API</span> <span>api.example.net</span></div>
				<div data-scope-asset-description><p>Fallback title</p></div>
			</div>
		</div>
	</section>
	<section>
		<div data-bounty-table="">
			<table class="gbf-table">
				<thead><tr><th>Severity</th><th>Reward</th></tr></thead>
				<tbody>
					<tr><td><span class="gbf-severity">Critical</span></td><td>USD 1,000+</td></tr>
					<tr><td><span class="gbf-severity">High</span></td><td>EUR 500</td></tr>
					<tr><td><span class="gbf-severity">Medium</span></td><td>£250 – £400</td></tr>
				</tbody>
			</table>
		</div>
	</section>
	</body></html>`

	d, err := parseEngagementHTML([]byte(raw))
	if err != nil {
		t.Fatalf("parseEngagementHTML: %v", err)
	}
	if d.Status != "paused" || d.Kind != "vdp" || d.RequiredVerificationLevel != "background_check" {
		t.Errorf("unexpected metadata: status=%q kind=%q verif=%q", d.Status, d.Kind, d.RequiredVerificationLevel)
	}
	if len(d.Scope) != 1 || d.Scope[0].Pattern != "api.example.net" || d.Scope[0].Kind != "API" {
		t.Errorf("unexpected fallback scope asset: %+v", d.Scope)
	}
	if len(d.Bounty) != 3 {
		t.Fatalf("got %d bounty tiers, want 3: %+v", len(d.Bounty), d.Bounty)
	}
	if d.Bounty[0].Min != 1000 || d.Bounty[0].Max != 0 || d.Bounty[0].Currency != "USD" {
		t.Errorf("unexpected 1,000+ tier: %+v", d.Bounty[0])
	}
	if d.Bounty[1].Min != 0 || d.Bounty[1].Max != 500 || d.Bounty[1].Currency != "EUR" {
		t.Errorf("unexpected single-amount tier: %+v", d.Bounty[1])
	}
	if d.Bounty[2].Min != 250 || d.Bounty[2].Max != 400 || d.Bounty[2].Currency != "GBP" {
		t.Errorf("unexpected GBP range tier: %+v", d.Bounty[2])
	}

	detail := buildScopeDetail(d, false)
	if detail.Requirements == nil || !detail.Requirements.IDVerified || !detail.Requirements.Cleared {
		t.Errorf("expected IDVerified+Cleared for background_check, got %+v", detail.Requirements)
	}
	if len(detail.Rewards) != 1 || detail.Rewards[0].Critical.Max != 1000 || detail.Rewards[0].High.Max != 500 || detail.Rewards[0].Medium.Min != 250 {
		t.Errorf("unexpected RewardRow: %+v", detail.Rewards)
	}
}

func TestCleanScopePattern(t *testing.T) {
	tests := []struct {
		raw        string
		wantClean  string
		wantPrefix string
		wantParen  string
	}{
		{"Website: app.example.com", "app.example.com", "Website", ""},
		{"my.dev.example.ch: Portal", "my.dev.example.ch", "Portal", ""},
		{"example-bank/id655514846: Apple app", "example-bank/id655514846", "Apple app", ""},
		{"id.example.com (only misconfigurations)", "id.example.com", "", "only misconfigurations"},
		{"IAM: id.example.com (only misconfigurations)", "id.example.com", "IAM", "only misconfigurations"},
		{"https://example.ch:8443", "https://example.ch:8443", "", ""},
		{"https://example.ch:8443/api", "https://example.ch:8443/api", "", ""},
		{"example.ch:8443", "example.ch:8443", "", ""},
		{"https://example.ch", "https://example.ch", "", ""},
		{"www.example.(com|ch)", "www.example.(com|ch)", "", ""},
		{"Verification process API", "Verification process API", "", ""},
	}
	for _, tc := range tests {
		clean, pref, paren := cleanScopePattern(tc.raw)
		if clean != tc.wantClean || pref != tc.wantPrefix || paren != tc.wantParen {
			t.Errorf("cleanScopePattern(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, clean, pref, paren, tc.wantClean, tc.wantPrefix, tc.wantParen)
		}
	}
}

func TestParseEngagementHTML_RulesAcceptanceAndScopeEdgeCases(t *testing.T) {
	pendingHTML := `<!doctype html><html><body>
		<form action="/engagements/acme/acme-bounty/rules/accept" method="post">
			<input type="hidden" name="csrf_token" value="tok123">
		</form>
		<section data-program-scope>
			<h3>In Scope</h3>
			<div data-scope-asset="Not in Scope"><span class="gbf-tag">Web</span></div>
			<div data-scope-asset="Abacus-ERP"><span class="gbf-tag">Web</span></div>
		</section>
	</body></html>`
	d, err := parseEngagementHTML([]byte(pendingHTML))
	if err != nil {
		t.Fatal(err)
	}
	if d.RulesAccepted || !d.rulesStateKnown {
		t.Fatalf("pending HTML: RulesAccepted=%v rulesStateKnown=%v", d.RulesAccepted, d.rulesStateKnown)
	}
	det := buildScopeDetail(d, false)
	if !det.Requirements.Terms || det.Requirements.TermsAccepted == nil || *det.Requirements.TermsAccepted {
		t.Errorf("pending requirements = %+v", det.Requirements)
	}
	entries := convertScopeEntries(d.Scope, true)
	if len(entries) != 2 || entries[0].InScope || entries[1].AssetType != scope.AssetOther {
		t.Errorf("unexpected entries: %+v", entries)
	}

	acceptedHTML := `<!doctype html><html><body>
		<p>You have <strong>accepted the rules of engagement</strong> for this program.</p>
	</body></html>`
	d2, err := parseEngagementHTML([]byte(acceptedHTML))
	if err != nil {
		t.Fatal(err)
	}
	if !d2.RulesAccepted || !d2.rulesStateKnown {
		t.Fatalf("accepted HTML: RulesAccepted=%v rulesStateKnown=%v", d2.RulesAccepted, d2.rulesStateKnown)
	}
	det2 := buildScopeDetail(d2, false)
	if !det2.Requirements.Terms || det2.Requirements.TermsAccepted == nil || !*det2.Requirements.TermsAccepted {
		t.Errorf("accepted requirements = %+v", det2.Requirements)
	}
}

func TestParseEngagementHTML_AccessDataExtraSectionsAndProse(t *testing.T) {
	raw := `<!doctype html><html><body>
		<section>
			<h2>Scope</h2>
			<div data-program-scope>
				<h3>In Scope</h3>
				<div data-scope-asset="app.example.com"><span class="gbf-tag">Web</span></div>
			</div>
		</section>
		<section>
			<h2>Access Data and Test Accounts</h2>
			<div class="gbf-prose">
				<h3>Admin Accounts</h3>
				<pre>
  username: DemoUser
  password: demo-pass
  url: https://portal.example.net
				</pre>
			</div>
		</section>
		<section>
			<h2>Test Environment Setup</h2>
			<div class="gbf-prose">
				<p>Please use:
				  <strong>v1</strong>
				  endpoints.</p>
				<dl>
					<dt>Required Header</dt>
					<dd>X-BugBounty: DemoUser</dd>
				</dl>
			</div>
		</section>
		<section>
			<h2>Safe Harbor</h2>
			<div class="gbf-prose"><p>Research conducted in good faith is authorized.</p></div>
		</section>
		<section>
			<h2>Leaderboard</h2>
			<div><p>Top hunters table</p></div>
		</section>
		<section>
			<h2>Recent Activity</h2>
			<div><p>Recent submissions</p></div>
		</section>
	</body></html>`

	d, err := parseEngagementHTML([]byte(raw))
	if err != nil {
		t.Fatalf("parseEngagementHTML: %v", err)
	}
	if len(d.Scope) != 1 || d.Scope[0].Pattern != "app.example.com" {
		t.Fatalf("expected section wrapping data-program-scope to extract scope, got %+v", d.Scope)
	}
	access := string(d.Program.AccessData)
	for _, want := range []string{"### Admin Accounts", "```", "  username: DemoUser", "  password: demo-pass", "  url: https://portal.example.net"} {
		if !strings.Contains(access, want) {
			t.Errorf("AccessData missing %q:\n%s", want, access)
		}
	}
	if d.Program.SafeHarbor != "Research conducted in good faith is authorized." {
		t.Errorf("unexpected SafeHarbor: %q", d.Program.SafeHarbor)
	}
	if len(d.Program.ExtraSections) != 1 {
		t.Fatalf("got %d ExtraSections, want 1 (ignored Leaderboard/Recent Activity): %+v", len(d.Program.ExtraSections), d.Program.ExtraSections)
	}
	sec := d.Program.ExtraSections[0]
	if sec.Heading != "Test Environment Setup" {
		t.Errorf("ExtraSection heading = %q", sec.Heading)
	}
	if !strings.Contains(sec.Body, "Please use: v1 endpoints.") {
		t.Errorf("expected multiline inline spacing preserved, got %q", sec.Body)
	}
	if !strings.Contains(sec.Body, "Required Header") || !strings.Contains(sec.Body, "X-BugBounty: DemoUser") {
		t.Errorf("expected dl/dt/dd content in ExtraSection body, got %q", sec.Body)
	}

	policy := buildPolicy(d)
	for _, want := range []string{
		"## Access Data & Test Accounts",
		"### Admin Accounts",
		"## Safe Harbor",
		"## Test Environment Setup",
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("buildPolicy missing %q:\n%s", want, policy)
		}
	}

	// Test div/article container with leading h2 and data-program-credentials attribute.
	divHTML := `<!doctype html><html><body>
		<article>
			<header><h2>Test Credentials</h2></header>
			<p>Account: DemoUser / demo-pass</p>
		</article>
		<div class="wrapper">
			<section><h2>Custom Section</h2><p>Wrapped inside outer div</p></section>
		</div>
	</body></html>`
	dDiv, err := parseEngagementHTML([]byte(divHTML))
	if err != nil {
		t.Fatalf("parseEngagementHTML div/article: %v", err)
	}
	if !strings.Contains(string(dDiv.Program.AccessData), "Account: DemoUser / demo-pass") {
		t.Errorf("expected article leading h2 to populate AccessData, got %q", dDiv.Program.AccessData)
	}
	if len(dDiv.Program.ExtraSections) != 1 || dDiv.Program.ExtraSections[0].Heading != "Custom Section" {
		t.Errorf("expected Custom Section extracted, got %+v", dDiv.Program.ExtraSections)
	}

	attrHTML := `<!doctype html><html><body>
		<div data-program-access-data>
			<h4>Staging</h4>
			<pre>token=demo-pass</pre>
		</div>
	</body></html>`
	dAttr, err := parseEngagementHTML([]byte(attrHTML))
	if err != nil {
		t.Fatalf("parseEngagementHTML attr: %v", err)
	}
	if !strings.Contains(string(dAttr.Program.AccessData), "#### Staging") || !strings.Contains(string(dAttr.Program.AccessData), "token=demo-pass") {
		t.Errorf("expected data-program-access-data to populate AccessData, got %q", dAttr.Program.AccessData)
	}
}

func TestParseRulesSection_NoFalsePositiveDisallowed(t *testing.T) {
	raw := `<!doctype html><html><body>
		<section data-program-rules>
			<h2>Rules</h2>
			<div data-program-rules-text>
				<div class="gbf-prose" data-prose>
					<p>General guidance:</p>
					<ul>
						<li>Include clear reproduction steps in your report.</li>
						<li>Test only with your own accounts.</li>
					</ul>
				</div>
			</div>
			<ul>
				<li><svg aria-label="check" data-src="/static/check.svg"></svg><span>Automated scanning under 5 rps</span></li>
				<li><svg aria-label="x" data-src="/static/x.svg"></svg><span>Phishing employees</span></li>
				<li><span>Plain informational bullet without icon</span></li>
			</ul>
		</section>
	</body></html>`

	d, err := parseEngagementHTML([]byte(raw))
	if err != nil {
		t.Fatalf("parseEngagementHTML: %v", err)
	}
	if len(d.Program.TestingAllowed) != 1 || d.Program.TestingAllowed[0] != "Automated scanning under 5 rps" {
		t.Errorf("TestingAllowed = %v, want [Automated scanning under 5 rps]", d.Program.TestingAllowed)
	}
	if len(d.Program.TestingDisallowed) != 1 || d.Program.TestingDisallowed[0] != "Phishing employees" {
		t.Errorf("TestingDisallowed = %v, want [Phishing employees]", d.Program.TestingDisallowed)
	}
	if !strings.Contains(d.Program.RulesText, "- Include clear reproduction steps in your report.") {
		t.Errorf("RulesText lost bullet list: %q", d.Program.RulesText)
	}
}

func TestParseScopeSection_DescriptionBulletsAndProseCode(t *testing.T) {
	raw := `<!doctype html><html><body>
		<section data-program-scope>
			<h3>In Scope</h3>
			<div data-scope-asset="Partnerhub">
				<span class="gbf-tag">Web</span>
				<div data-scope-asset-description>
					<div class="gbf-prose" data-prose>
						<p>Includes <code>partnerhub</code> endpoints:</p>
						<ul>
							<li>https://partner.example.ch</li>
							<li>https://auth.partner.example.ch/oauth</li>
						</ul>
						<p>Do not download from https://downloads.example.ch/agent.dmg</p>
					</div>
				</div>
			</div>
			<div data-scope-asset="ch.swissbankers.mycard">
				<span class="gbf-tag">Mobile</span>
			</div>
			<div data-scope-asset="https://github.com/example/core">
				<span class="gbf-tag">Source Code</span>
			</div>
		</section>
	</body></html>`

	d, err := parseEngagementHTML([]byte(raw))
	if err != nil {
		t.Fatalf("parseEngagementHTML: %v", err)
	}
	if len(d.Scope) != 3 {
		t.Fatalf("got %d scope entries, want 3", len(d.Scope))
	}
	if !strings.Contains(d.Scope[0].Description, "- https://partner.example.ch") || !strings.Contains(d.Scope[0].Description, "`partnerhub`") {
		t.Errorf("unexpected description bullets/code: %q", d.Scope[0].Description)
	}
	entries := convertScopeEntries(d.Scope, true)
	byIdent := map[string]string{}
	for _, e := range entries {
		byIdent[e.Identifier] = e.AssetType
	}
	if byIdent["https://partner.example.ch"] != scope.AssetURL && byIdent["partner.example.ch"] != scope.AssetDomain {
		t.Errorf("missing partner.example.ch target in %+v", entries)
	}
	if byIdent["https://auth.partner.example.ch/oauth"] != scope.AssetURL {
		t.Errorf("missing auth.partner.example.ch/oauth in %+v", entries)
	}
	if _, leaked := byIdent["https://downloads.example.ch/agent.dmg"]; leaked {
		t.Errorf("prose download link leaked into targets: %+v", entries)
	}
	if byIdent["ch.swissbankers.mycard"] != scope.AssetAndroid {
		t.Errorf("ch.swissbankers.mycard type = %q, want android", byIdent["ch.swissbankers.mycard"])
	}
	if byIdent["https://github.com/example/core"] != scope.AssetSourceCode {
		t.Errorf("source code type = %q, want source_code", byIdent["https://github.com/example/core"])
	}
}

func TestParseReportDetailHTML(t *testing.T) {
	raw := `<!doctype html><html><body>
		<main data-report-detail>
			<section data-report-section="description">
				<h3>Description</h3>
				<div data-prose><p>XSS in <code>bio</code> field.</p></div>
			</section>
			<section data-report-section="steps">
				<div data-prose><ol><li>Open <code>/profile</code></li><li>Submit payload</li></ol></div>
			</section>
			<section data-report-section="poc">
				<div data-prose><pre><code class="language-json">{"bio":"&lt;svg/onload=alert(1)&gt;"}</code></pre></div>
			</section>
			<section data-report-section="impact">
				<div data-prose><p>Session hijack.</p></div>
			</section>
			<section data-report-section="recommendation">
				<div data-prose><p>Escape HTML output.</p></div>
			</section>
			<section data-activity-feed>
				<article data-feed-entry data-feed-kind="comment" data-feed-id="feed-1">
					<span class="gbf-feed-title">triager_bob</span>
					<span class="gbf-feed-time">Oct 16, 2026 11:30 CET</span>
					<div class="gbf-feed-text"><p>Confirmed with <code>curl</code>.</p></div>
				</article>
				<article data-feed-entry data-feed-kind="transition" data-feed-id="feed-2">
					<span class="gbf-feed-title">Status changed from new to triaging</span>
					<span class="gbf-feed-time">Oct 15, 2026 09:15</span>
				</article>
			</section>
		</main>
	</body></html>`

	d, ok := parseReportDetailHTML([]byte(raw))
	if !ok || d.Body == nil {
		t.Fatalf("parseReportDetailHTML ok=%v body=%v", ok, d.Body)
	}
	if d.Body.Description != "XSS in `bio` field." {
		t.Errorf("Description = %q", d.Body.Description)
	}
	if !strings.Contains(d.Body.Steps, "- Open `/profile`") {
		t.Errorf("Steps = %q", d.Body.Steps)
	}
	wantPoC := "```json\n{\"bio\":\"<svg/onload=alert(1)>\"}\n```"
	if d.Body.PoC != wantPoC {
		t.Errorf("PoC = %q, want %q", d.Body.PoC, wantPoC)
	}
	if d.Body.Impact != "Session hijack." || d.Body.Recommendation != "Escape HTML output." {
		t.Errorf("Impact=%q Recommendation=%q", d.Body.Impact, d.Body.Recommendation)
	}
	if len(d.Activity) != 2 {
		t.Fatalf("Activity len = %d, want 2", len(d.Activity))
	}
	if d.Activity[0].Author.Name != "triager_bob" || d.Activity[0].At != "2026-10-16T09:30:00Z" || d.Activity[0].Body != "Confirmed with `curl`." {
		t.Errorf("Activity[0] = %+v", d.Activity[0])
	}
	if d.Activity[1].Kind != "transition" || d.Activity[1].At != "2026-10-15T09:15:00Z" {
		t.Errorf("Activity[1] = %+v", d.Activity[1])
	}

	if _, ok := parseReportDetailHTML([]byte(`<html><body><p>Not a report</p></body></html>`)); ok {
		t.Error("expected ok=false when data-report-detail is missing")
	}
}
