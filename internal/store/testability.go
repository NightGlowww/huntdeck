package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/testability"
)

type profileTextFields struct {
	Introduction     string                   `json:"introduction"`
	Campaign         string                   `json:"campaign"`
	InScope          string                   `json:"in_scope"`
	OutScope         string                   `json:"out_of_scope"`
	FAQ              string                   `json:"faq"`
	CredentialScopes []string                 `json:"credential_scopes"`
	CredentialPool   *platform.CredentialPool `json:"credential_pool"`
}

func programPolicyText(policy, profileJSON string) string {
	var parts []string
	if t := strings.TrimSpace(policy); t != "" {
		parts = append(parts, t)
	}
	if strings.TrimSpace(profileJSON) != "" {
		var pf profileTextFields
		if json.Unmarshal([]byte(profileJSON), &pf) == nil {
			for _, s := range []string{pf.Introduction, pf.InScope, pf.OutScope, pf.FAQ, pf.Campaign} {
				if t := strings.TrimSpace(s); t != "" {
					parts = append(parts, t)
				}
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func profileOffersCreds(profileJSON string) bool {
	if strings.TrimSpace(profileJSON) == "" {
		return false
	}
	var pf profileTextFields
	if json.Unmarshal([]byte(profileJSON), &pf) != nil {
		return false
	}
	return len(pf.CredentialScopes) > 0 || pf.CredentialPool != nil
}

func rewardTableTopUSD(rewards []platform.RewardRow, currency string) (float64, bool) {
	if len(rewards) == 0 {
		return 0, false
	}
	var crit, anyMax float64
	for _, r := range rewards {
		if finiteQueueValue(r.Critical.Max) && r.Critical.Max > 0 {
			crit = math.Max(crit, r.Critical.Max)
		}
		for _, v := range []float64{r.Low.Max, r.Medium.Max, r.High.Max, r.Critical.Max} {
			if finiteQueueValue(v) && v > 0 {
				anyMax = math.Max(anyMax, v)
			}
		}
	}
	top := anyMax
	if crit > 0 {
		top = crit
	}
	if top <= 0 {
		return 0, false
	}
	return USDValue(top, currency)
}

func isFortress(private bool, validSat, hc, reports90d, effectiveInScope int, paidTotal *float64, currency string) bool {
	if private {
		return false
	}
	var paidTotalUSD float64
	var paidTotalOK bool
	if paidTotal != nil {
		paidTotalUSD, paidTotalOK = USDValue(*paidTotal, currency)
	}
	eff := max(1, effectiveInScope)
	satPer := float64(validSat) / float64(eff)
	hcPer := float64(hc) / float64(eff)
	r90Per := float64(reports90d) / float64(eff)
	mega := (validSat >= 1500 || hc >= 1200 || (paidTotalOK && paidTotalUSD >= 2_000_000)) &&
		(satPer >= 15 || hcPer >= 12 || r90Per >= 4 || (paidTotalOK && paidTotalUSD/float64(eff) >= 50_000))
	dense := ((validSat >= 500 && satPer >= 20) || (hc >= 400 && hcPer >= 15) || (paidTotalOK && paidTotalUSD >= 750_000 && paidTotalUSD/float64(eff) >= 35_000)) &&
		!(reports90d > 0 && r90Per < 2.5)
	return mega || dense
}

func maxIntPtr(ptrs ...*int) int {
	best := 0
	for _, p := range ptrs {
		if p != nil && *p > best {
			best = *p
		}
	}
	return best
}

func reports90dFromPtrs(r90, r7, rMonth *int) int {
	switch {
	case r90 != nil && *r90 >= 0:
		return *r90
	case r7 != nil && *r7 >= 0:
		return int(math.Round(float64(*r7) * 90.0 / 7.0))
	case rMonth != nil && *rMonth >= 0:
		return *rMonth * 3
	default:
		return 0
	}
}

func validSaturationCountPtrs(rewarded, resolved, accepted, knownUnique *int) int {
	var scaled *int
	if knownUnique != nil && *knownUnique > 0 {
		v := 2 * *knownUnique
		scaled = &v
	}
	return maxIntPtr(rewarded, resolved, accepted, scaled)
}

func saturationCountPtrs(rewarded, resolved, accepted, total, knownUnique *int) int {
	var scaled *int
	if knownUnique != nil && *knownUnique > 0 {
		v := 2 * *knownUnique
		scaled = &v
	}
	return maxIntPtr(rewarded, resolved, accepted, total, scaled)
}

func isSandboxOrAPIEntry(assetType, identifier, instruction string) bool {
	if strings.EqualFold(assetType, "api") {
		return true
	}
	id := strings.ToLower(identifier)
	instr := strings.ToLower(instruction)
	for _, kw := range []string{"sandbox", "staging", "swagger", "openapi", "graphql"} {
		if strings.Contains(id, kw) || strings.Contains(instr, kw) {
			return true
		}
	}
	return false
}

type wildcardRule struct {
	suffix  string
	addedAt time.Time
}

func normalizeWildcardSuffix(value string) string {
	s := strings.ToLower(strings.TrimSpace(value))
	s = strings.TrimSuffix(s, ".")
	for strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	return strings.TrimSuffix(s, ".")
}

func normalizeHostForWildcard(value string) string {
	s := strings.TrimSpace(value)
	if s == "" {
		return ""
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
	return strings.TrimSuffix(s, ".")
}

func isCoveredByWildcard(rules []wildcardRule, kind, value string, addedAt time.Time) bool {
	if len(rules) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "domain", "url":
	default:
		return false
	}
	h := normalizeHostForWildcard(value)
	if h == "" {
		return false
	}
	for _, rule := range rules {
		if rule.suffix == "" || !strings.HasSuffix(h, "."+rule.suffix) {
			continue
		}
		if rule.addedAt.IsZero() || addedAt.IsZero() || !addedAt.Before(rule.addedAt) {
			return true
		}
	}
	return false
}

func qualifiesAsNewRoot(kind, value, apex string, coveredByWildcard bool) bool {
	return apex != "" &&
		!coveredByWildcard &&
		!testability.IsInternalOrNonRoutable(kind, value) &&
		!testability.IsThirdPartyStoreOrRepoHost(kind, value) &&
		!testability.IsSharedMultiTenantApex(apex)
}

type scopeSurfaceAgg struct {
	distinctApexes       int
	wildcardApexes       int
	webEntries           int
	nonWebEntries        int
	webOrAPIEntries      int
	hasSandboxOrAPIScope bool
	stagingOnly          bool
	earliestScopeAt      time.Time
}

type credStateAgg struct {
	heldAccounts int
	offered      bool
}

func readScopeSurfaceAggs(ctx context.Context, reader queueReader) (map[int64]scopeSurfaceAgg, map[int64][]wildcardRule, error) {
	out := map[int64]scopeSurfaceAgg{}
	rows, err := reader.QueryContext(ctx, `
		SELECT program_id,
			SUM(CASE WHEN asset_type IN ('wildcard','domain','url','api') THEN 1 ELSE 0 END),
			SUM(CASE WHEN asset_type NOT IN ('wildcard','domain','url','api') THEN 1 ELSE 0 END),
			SUM(CASE WHEN asset_type IN ('wildcard','domain','url','api','android','ios') THEN 1 ELSE 0 END),
			SUM(CASE WHEN asset_type = 'api'
				OR lower(identifier) LIKE '%sandbox%'
				OR lower(identifier) LIKE '%staging%'
				OR lower(identifier) LIKE '%swagger%'
				OR lower(identifier) LIKE '%openapi%'
				OR lower(identifier) LIKE '%graphql%'
				OR lower(instruction) LIKE '%sandbox%'
				OR lower(instruction) LIKE '%staging%'
				OR lower(instruction) LIKE '%swagger%'
				OR lower(instruction) LIKE '%openapi%'
				OR lower(instruction) LIKE '%graphql%'
				THEN 1 ELSE 0 END),
			MIN(COALESCE(NULLIF(platform_created_at, ''), NULLIF(added_at, '')))
		FROM scope_entries
		WHERE in_scope = 1 AND removed_at IS NULL
		GROUP BY program_id`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var pid int64
		var a scopeSurfaceAgg
		var sandboxCount int
		var earliest sql.NullString
		if err := rows.Scan(&pid, &a.webEntries, &a.nonWebEntries, &a.webOrAPIEntries, &sandboxCount, &earliest); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		a.hasSandboxOrAPIScope = sandboxCount > 0
		a.earliestScopeAt = parseQueueTS(earliest.String)
		out[pid] = a
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}

	rows, err = reader.QueryContext(ctx, `
		SELECT t.program_id,
			COUNT(DISTINCT CASE WHEN t.kind IN ('wildcard','domain','url') AND t.apex <> '' THEN t.apex END),
			COUNT(DISTINCT CASE WHEN t.kind = 'wildcard' AND t.apex <> '' THEN t.apex END)
		FROM scope_targets t
		JOIN scope_entries e ON e.id = t.scope_entry_id
		WHERE e.in_scope = 1 AND e.removed_at IS NULL
		GROUP BY t.program_id`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var pid int64
		var distinctApexes, wildcardApexes int
		if err := rows.Scan(&pid, &distinctApexes, &wildcardApexes); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		a := out[pid]
		a.distinctApexes = distinctApexes
		a.wildcardApexes = wildcardApexes
		out[pid] = a
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}

	rows, err = reader.QueryContext(ctx, `
		SELECT program_id, asset_type, identifier, instruction
		FROM scope_entries
		WHERE in_scope = 1 AND removed_at IS NULL
			AND asset_type IN ('wildcard','domain','url','api')`)
	if err != nil {
		return nil, nil, err
	}
	webCounts := map[int64]int{}
	allStaging := map[int64]bool{}
	for rows.Next() {
		var pid int64
		var assetType, identifier, instruction string
		if err := rows.Scan(&pid, &assetType, &identifier, &instruction); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		if testability.IsInternalOrNonRoutable(assetType, identifier) ||
			testability.IsThirdPartyStoreOrRepoHost(assetType, identifier) {
			continue
		}
		if webCounts[pid] == 0 {
			allStaging[pid] = true
		}
		webCounts[pid]++
		if allStaging[pid] && !testability.IsStagingOrTestnetTarget(assetType, identifier, instruction) {
			allStaging[pid] = false
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	for pid, n := range webCounts {
		if n > 0 && allStaging[pid] {
			a := out[pid]
			a.stagingOnly = true
			out[pid] = a
		}
	}

	wildcards, err := readWildcardRules(ctx, reader)
	if err != nil {
		return nil, nil, err
	}
	return out, wildcards, nil
}

func readWildcardRules(ctx context.Context, reader queueReader) (map[int64][]wildcardRule, error) {
	rows, err := reader.QueryContext(ctx, `
		SELECT t.program_id, t.value,
			CASE WHEN e.added_bound = 1 OR e.added_at IS NULL OR e.added_at = ''
				THEN ''
				ELSE e.added_at
			END
		FROM scope_targets t
		JOIN scope_entries e ON e.id = t.scope_entry_id
		WHERE e.in_scope = 1 AND e.removed_at IS NULL
			AND t.kind = 'wildcard' AND t.value <> ''`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	type ruleKey struct {
		pid    int64
		suffix string
	}
	earliest := map[ruleKey]time.Time{}
	order := map[int64][]string{}
	for rows.Next() {
		var pid int64
		var rawValue, addedStr string
		if err := rows.Scan(&pid, &rawValue, &addedStr); err != nil {
			return nil, err
		}
		suffix := normalizeWildcardSuffix(rawValue)
		if suffix == "" {
			continue
		}
		addedAt := parseQueueTS(addedStr)
		k := ruleKey{pid: pid, suffix: suffix}
		cur, exists := earliest[k]
		if !exists {
			earliest[k] = addedAt
			order[pid] = append(order[pid], suffix)
		} else if !cur.IsZero() && (addedAt.IsZero() || addedAt.Before(cur)) {
			earliest[k] = addedAt
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make(map[int64][]wildcardRule, len(order))
	for pid, suffixes := range order {
		rules := make([]wildcardRule, 0, len(suffixes))
		for _, suffix := range suffixes {
			rules = append(rules, wildcardRule{suffix: suffix, addedAt: earliest[ruleKey{pid: pid, suffix: suffix}]})
		}
		out[pid] = rules
	}
	return out, nil
}

func readCredStateAggs(ctx context.Context, reader queueReader) (map[int64]credStateAgg, error) {
	rows, err := reader.QueryContext(ctx, `
		SELECT program_id,
			SUM(CASE WHEN held = 1 AND revoked = 0 THEN 1 ELSE 0 END),
			MAX(CASE WHEN offered = 1 THEN 1 ELSE 0 END)
		FROM test_credentials
		WHERE gone_at IS NULL
		GROUP BY program_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]credStateAgg{}
	for rows.Next() {
		var pid int64
		var a credStateAgg
		var offered int
		if err := rows.Scan(&pid, &a.heldAccounts, &offered); err != nil {
			return nil, err
		}
		a.offered = offered > 0
		out[pid] = a
	}
	return out, rows.Err()
}
