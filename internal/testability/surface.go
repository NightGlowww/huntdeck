package testability

import (
	"math"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	reRegionInstruction = regexp.MustCompile(`(?i)^\s*regions?\s*:`)
	reGatewayToken      = regexp.MustCompile(`(?i)(?:^|[-.])(gw|scf|cf|edge|ingress|lb)(?:[-.]|$)`)
	reCloudRegionToken  = regexp.MustCompile(`(?i)\.(aws|gcp|azure|euce\d|usea\d|apse\d|saea\d|afso\d|meso\d|euso\d|apso\d|(?:eu|us|ap|sa|af|me)-(?:north|south|east|west|central|northeast|southeast)-\d)\.`)
	reCloudRegionLabel  = regexp.MustCompile(`(?i)(?:^|\.)(?:us|eu|ap|sa|ca|me|af|cn|il)-(?:east|west|north|south|central|northeast|southeast|northwest|southwest)-[1-9](?:\.|$)`)
	reInfraShardRegion  = regexp.MustCompile(`(?i)^(?:oos|s3|oss|cos|obs|cdn|pop|edge|gw|scf|relay|turn|stun)[0-9-]*\.(?:eu|us|ap|cn|me|sa|ca|af)(?:[.-]|$)`)
	reRichSurface       = regexp.MustCompile(`(?i)(?:^|[./-])(api|graphql|sandbox|staging|uat|dev|portal|console|admin|partner|dashboard|app|auth|sso|oauth)(?:[./-]|$)`)

	nonRoutablePrefixes = []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (RFC 5737)
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (RFC 5737)
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (RFC 5737)
		netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation (RFC 3849)
		netip.MustParsePrefix("198.18.0.0/15"),   // Benchmark testing (RFC 2544)
	}

	internalHostSuffixes = []string{
		"localhost",
		"internal",
		"local",
		"corp",
		"lan",
		"home.arpa",
		"intranet",
		"localdomain",
		"priv",
	}

	thirdPartyStoreOrRepoHosts = []string{
		"play.google.com",
		"apps.apple.com",
		"itunes.apple.com",
		"testflight.apple.com",
		"chrome.google.com",
		"chromewebstore.google.com",
		"microsoftedge.microsoft.com",
		"addons.mozilla.org",
		"addons.opera.com",
		"marketplace.visualstudio.com",
		"github.com",
		"gitlab.com",
		"bitbucket.org",
		"npmjs.com",
		"pypi.org",
		"rubygems.org",
		"crates.io",
		"packagist.org",
		"hub.docker.com",
		"docker.io",
		"sourceforge.net",
		"huggingface.co",
		"figma.com",
		"linktr.ee",
	}

	sharedMultiTenantHosts = []string{
		"amazonaws.com",
		"cloudfront.net",
		"azurewebsites.net",
		"azureedge.net",
		"windows.net",
		"azure.com",
		"trafficmanager.net",
		"herokuapp.com",
		"herokudns.com",
		"vercel.app",
		"netlify.app",
		"pages.dev",
		"workers.dev",
		"r2.dev",
		"fly.dev",
		"onrender.com",
		"railway.app",
		"appspot.com",
		"run.app",
		"cloudfunctions.net",
		"web.app",
		"firebaseapp.com",
		"github.io",
		"gitlab.io",
		"zendesk.com",
		"freshdesk.com",
		"myshopify.com",
		"force.com",
		"salesforce.com",
		"notion.site",
	}
)

func hasHostOrSubdomain(host, domain string) bool {
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func extractHost(value string) string {
	s := strings.TrimSpace(value)
	if s == "" {
		return ""
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return ""
	}
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return addr.String()
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if i := strings.LastIndexByte(s, '@'); i >= 0 {
			s = s[i+1:]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else {
			s = strings.Trim(s, "[]")
		}
	}
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	for strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	return strings.TrimSuffix(s, ".")
}

func isNonRoutableAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	for _, p := range nonRoutablePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// IsInternalOrNonRoutable reports whether a scope entry points to a loopback,
// private, link-local, unspecified, multicast, CGNAT, documentation, benchmark,
// or internal-only hostname. Documentation domains (.example, .example.com,
// .example.net, .example.org, .test) are intentionally never flagged.
func IsInternalOrNonRoutable(kind, value string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "source", "android", "ios", "hardware", "smart_contract":
		return false
	}
	raw := strings.TrimSpace(value)
	if raw == "" {
		return false
	}
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		addr := prefix.Masked().Addr()
		if addr.Is4In6() && prefix.Bits() >= 96 {
			addr = addr.Unmap()
		}
		return isNonRoutableAddr(addr)
	}
	if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return isNonRoutableAddr(addr)
	}
	host := extractHost(raw)
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return isNonRoutableAddr(addr)
	}
	for _, sfx := range internalHostSuffixes {
		if hasHostOrSubdomain(host, sfx) {
			return true
		}
	}
	return false
}

// IsThirdPartyStoreOrRepoHost reports whether a web/domain/wildcard scope entry
// points to a third-party app store, extension store, package registry, code
// host, or link-aggregator host rather than a target-owned service.
func IsThirdPartyStoreOrRepoHost(kind, value string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "url", "domain", "wildcard":
	case "":
		lv := strings.ToLower(strings.TrimSpace(value))
		if !strings.HasPrefix(lv, "http://") && !strings.HasPrefix(lv, "https://") {
			return false
		}
	default:
		return false
	}
	host := extractHost(value)
	if host == "" {
		return false
	}
	for _, d := range thirdPartyStoreOrRepoHosts {
		if hasHostOrSubdomain(host, d) {
			return true
		}
	}
	return false
}

// IsSharedMultiTenantApex reports whether a host or apex belongs to a shared
// third-party store, code-hosting, cloud PaaS/CDN, or SaaS multi-tenant domain.
func IsSharedMultiTenantApex(hostOrApex string) bool {
	host := extractHost(hostOrApex)
	if host == "" {
		return false
	}
	for _, d := range thirdPartyStoreOrRepoHosts {
		if hasHostOrSubdomain(host, d) {
			return true
		}
	}
	for _, d := range sharedMultiTenantHosts {
		if hasHostOrSubdomain(host, d) {
			return true
		}
	}
	return false
}

// EffectiveInScope collapses repetitive regional or subdomain host fan-out
// into a bounded effective surface count that never exceeds rawInScope.
func EffectiveInScope(rawInScope, distinctApexes, wildcardApexes, webEntries, nonWebEntries int) int {
	if rawInScope <= 0 {
		return 0
	}
	if distinctApexes <= 0 && nonWebEntries <= 0 {
		return max(0, rawInScope)
	}
	extraHosts := max(0, webEntries-distinctApexes)
	eff := distinctApexes + wildcardApexes + nonWebEntries + int(math.Round(2*math.Log2(1+float64(extraHosts))))
	return max(1, min(rawInScope, eff))
}

// IsRegionalShard reports whether a scope host and its instruction describe a
// repeated regional gateway/edge shard rather than a distinct business surface.
func IsRegionalShard(host, instruction string) bool {
	if reRegionInstruction.MatchString(instruction) {
		return true
	}
	if reGatewayToken.MatchString(host) && reCloudRegionToken.MatchString(host) {
		return true
	}
	norm := extractHost(host)
	if norm == "" {
		return false
	}
	return reCloudRegionLabel.MatchString(norm) || reInfraShardRegion.MatchString(norm)
}

// IsRichBusinessSurface reports whether a scope entry represents an API,
// sandbox, developer portal, admin, auth, or application surface that is not
// internal/non-routable, a third-party store/repo host, or a regional shard.
func IsRichBusinessSurface(kind, value, instruction string) bool {
	if IsInternalOrNonRoutable(kind, value) || IsThirdPartyStoreOrRepoHost(kind, value) {
		return false
	}
	if IsRegionalShard(value, instruction) {
		return false
	}
	if strings.EqualFold(kind, "api") {
		return true
	}
	return reRichSurface.MatchString(value) || reRichSurface.MatchString(instruction)
}
