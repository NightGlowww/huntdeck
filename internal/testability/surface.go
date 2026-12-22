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
	reRichSurface       = regexp.MustCompile(`(?i)(?:^|[./-])(api|graphql|sandbox|portal|console|admin|partner|dashboard|app|auth|sso|oauth)(?:[./-]|$)`)
	reAPIEndpointToken  = regexp.MustCompile(`(?i)(?:^|[./_-])(?:api|graphql|oauth2?|oidc|saml|webhook|rpc|grpc|swagger|openapi|v[1-9][0-9]*)(?:[./_-]|$)`)
	reStaticPath        = regexp.MustCompile(`(?i)/(?:blog|blogs|news|press|media|careers|jobs|about(?:-us)?|legal|privacy(?:-policy)?|terms(?:-of-(?:service|use))?|cookie(?:-policy)?|wp-content|static|downloads?|dl|releases|ext|installers?|binaries|dist|packages)(?:/|$)`)
	reStaticExt         = regexp.MustCompile(`(?i)\.(?:xpi|crx|dmg|exe|msi|msix|pkg|deb|rpm|appimage|apk|ipa|aab|jar|war|bin|iso|img|tgz|tar\.gz|tar\.bz2|tar\.xz|7z|rar|zip|gz|bz2|xz|pdf|png|jpe?g|gif|svg|webp|avif|ico|css|map|woff2?|ttf|otf|eot|mp4|mp3|webm|mov|avi|wav)$`)
	reStaticHost        = regexp.MustCompile(`(?i)^(?:blog|blogs|news|press|careers|jobs|status|downloads?|dl|static|assets|media|files|mirrors?|releases)\.`)
	reStagingHost       = regexp.MustCompile(`(?i)(?:^|[.-])(?:staging|stage|stg|testnet|devnet|uat|preprod|nonprod|sandbox)(?:[.-]|$)`)
	reStagingInstr      = regexp.MustCompile(`(?i)\b(?:staging[- ]only|testnet[- ]only|test environment only|non-production only|capped at low)\b`)
	reWebSocketHTTPWord = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:api|graphql|http|rest|oauth|portal|app|dashboard)(?:[^a-z0-9]|$)`)
	reWebSocketOnlyInst = regexp.MustCompile(`(?i)\bwebsocket[- ]only\b`)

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
		"aws.amazon.com",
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
		"cloudflare.com",
		"atlassian.net",
		"okta.com",
		"auth0.com",
		"b2clogin.com",
		"onmicrosoft.com",
		"sharepoint.com",
		"googleapis.com",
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

func extractPath(value string) string {
	s := strings.TrimSpace(value)
	if s == "" {
		return ""
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return ""
	}
	rest := s
	if i := strings.Index(s, "://"); i >= 0 {
		rest = s[i+3:]
	}
	pathPart := rest
	if qIdx := strings.IndexAny(rest, "?#"); qIdx >= 0 {
		pathPart = rest[:qIdx]
	}
	if j := strings.IndexByte(pathPart, '/'); j >= 0 {
		return rest[j:]
	}
	return ""
}

// IsStaticOrContentURL reports whether a web/domain/wildcard/api scope entry points
// to static assets or brochure/content pages rather than an active application
// or API surface.
func IsStaticOrContentURL(kind, value string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "url", "domain", "wildcard", "api", "":
	default:
		return false
	}
	s := strings.TrimSpace(value)
	if s == "" {
		return false
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return false
	}
	h := extractHost(s)
	path := extractPath(s)
	pathOnly := path
	if qIdx := strings.IndexAny(path, "?#"); qIdx >= 0 {
		pathOnly = path[:qIdx]
	}
	// Binary installers, browser extensions, and static assets are always
	// static regardless of host or path prefix (e.g. api.example.com/ext/a.xpi).
	if pathOnly != "" && reStaticExt.MatchString(pathOnly) {
		return true
	}
	// Explicit API endpoints override static path/host keywords such as
	// api.example.com/v1/blog or example.com/api/v2/downloads.
	if (h != "" && reAPIEndpointToken.MatchString(h)) || (pathOnly != "" && reAPIEndpointToken.MatchString(pathOnly)) {
		return false
	}
	if pathOnly != "" && reStaticPath.MatchString(pathOnly) {
		return true
	}
	return h != "" && reStaticHost.MatchString(h)
}

// IsStagingOrTestnetTarget reports whether a scope entry targets a staging,
// testnet, pre-production, or sandbox environment. Source and hardware kinds
// are never flagged.
func IsStagingOrTestnetTarget(kind, value, instruction string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "source", "hardware":
		return false
	}
	h := extractHost(value)
	if h != "" {
		if reStagingHost.MatchString(h) {
			return true
		}
		if strings.HasPrefix(h, "test.") && strings.Count(h, ".") >= 2 {
			return true
		}
	}
	return reStagingInstr.MatchString(instruction)
}

// IsWebSocketOnly reports whether a scope entry appears to expose only a
// WebSocket endpoint rather than a standard HTTP web or API surface.
func IsWebSocketOnly(kind, value, instruction string) bool {
	_ = kind
	lv := strings.ToLower(strings.TrimSpace(value))
	if strings.HasPrefix(lv, "ws://") || strings.HasPrefix(lv, "wss://") {
		return true
	}
	h := extractHost(value)
	if (strings.HasPrefix(h, "ws.") || strings.HasPrefix(h, "wss.")) &&
		!reWebSocketHTTPWord.MatchString(value) && !reWebSocketHTTPWord.MatchString(instruction) {
		return true
	}
	return reWebSocketOnlyInst.MatchString(instruction)
}

// IsHTTPWebOrAPISurface reports whether a scope entry is a routable,
// first-party, non-static, non-WebSocket-only web or API surface.
func IsHTTPWebOrAPISurface(kind, value, instruction string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "wildcard", "domain", "url", "api":
	default:
		return false
	}
	return !IsInternalOrNonRoutable(kind, value) &&
		!IsThirdPartyStoreOrRepoHost(kind, value) &&
		!IsStaticOrContentURL(kind, value) &&
		!IsWebSocketOnly(kind, value, instruction)
}

// IsRichBusinessSurface reports whether a scope entry represents an API,
// sandbox, developer portal, admin, auth, or application surface that is not
// internal/non-routable, a third-party store/repo host, static/content,
// WebSocket-only, or a regional shard.
func IsRichBusinessSurface(kind, value, instruction string) bool {
	if IsInternalOrNonRoutable(kind, value) || IsThirdPartyStoreOrRepoHost(kind, value) {
		return false
	}
	if IsStaticOrContentURL(kind, value) || IsWebSocketOnly(kind, value, instruction) {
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
