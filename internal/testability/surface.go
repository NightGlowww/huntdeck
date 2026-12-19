package testability

import (
	"math"
	"regexp"
	"strings"
)

var (
	reRegionInstruction = regexp.MustCompile(`(?i)^\s*regions?\s*:`)
	reGatewayToken      = regexp.MustCompile(`(?i)(?:^|[-.])(gw|scf|cf|edge|ingress|lb)(?:[-.]|$)`)
	reCloudRegionToken  = regexp.MustCompile(`(?i)\.(aws|gcp|azure|euce\d|usea\d|apse\d|saea\d|afso\d|meso\d|euso\d|apso\d|(?:eu|us|ap|sa|af|me)-(?:north|south|east|west|central|northeast|southeast)-\d)\.`)
	reRichSurface       = regexp.MustCompile(`(?i)(?:^|[./-])(api|graphql|sandbox|staging|uat|dev|portal|console|admin|partner|dashboard|app|auth|sso|oauth)(?:[./-]|$)`)
)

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
	return reGatewayToken.MatchString(host) && reCloudRegionToken.MatchString(host)
}

// IsRichBusinessSurface reports whether a scope entry represents an API,
// sandbox, developer portal, admin, auth, or application surface that is not
// merely a regional shard.
func IsRichBusinessSurface(kind, value, instruction string) bool {
	if IsRegionalShard(value, instruction) {
		return false
	}
	if strings.EqualFold(kind, "api") {
		return true
	}
	return reRichSurface.MatchString(value) || reRichSurface.MatchString(instruction)
}
