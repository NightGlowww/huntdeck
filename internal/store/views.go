package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/huntqueue"
	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/scope"
	"github.com/mdpsec/huntdeck/internal/testability"
)

// ProgramDetail is everything stored about one program.
type ProgramDetail struct {
	ProgramRef
	PlatformID   string
	OffersBounty bool
	Currency     string
	FastPayments bool
	SafeHarbor   bool
	TriageActive bool
	OpenScope    bool
	StartedAt    *time.Time
	JoinedAt     *time.Time
	// InvitePending is true while the user's invitation waits to be
	// accepted (platforms that list them: platform.InviteLister); InvitedAt
	// is when it was sent, where known.
	InvitePending bool
	InvitedAt     *time.Time
	// Collaboration, Industry, Country, TriageService and ReportCost are as
	// in platform.Program; nil or empty until a platform has said.
	Collaboration *bool
	Industry      string
	Country       string
	TriageService string
	ReportCost    *int
	// BountySplitting, OffersSwag, SafeHarborLevel and Disclosure are as in
	// platform.Program and platform.Facts; nil or empty until a platform
	// has said.
	BountySplitting *bool
	OffersSwag      *bool
	SafeHarborLevel string
	Disclosure      *bool
	FirstSeenAt     time.Time
	LastSeenAt      time.Time
	RemovedAt       *time.Time
	ScopeSyncedAt   *time.Time
	// ScopeCheckedAt is when the scope was last known to be current: fetched,
	// or reported unchanged by the platform.
	ScopeCheckedAt *time.Time
	// ScopeUnavailableAt is when the platform last refused to show the scope.
	ScopeUnavailableAt *time.Time
	ScopeFailedAt      *time.Time
	Entries            []EntryView // live entries first, then removed
	Stats              []UserStatsSnapshot
	PublicStats        *ProgramStats // latest public stats, if the platform has them
	Hunt               *HuntDetail   // nil until scored
	Policy             string        // program rules, Markdown
	// CredentialAssets are the scope entries with test credentials from the
	// platform.
	CredentialAssets []string
	Requirements     ProgramRequirements
	// Testing is the program's rules for test traffic; nil until a platform
	// has said.
	Testing                 *platform.TestingRules
	Ignored                 bool
	Tags                    []string
	Testability             testability.Assessment
	EffectiveInScope        int
	NewRoots90d             int
	AuthorizedRoots         []string
	AuthorizedHostsAndPaths []string
	StagingOnlyScope        bool
	VerifiedPayout90d       bool
	ZeroValidHistory        bool
	ArtexReady              bool
}

// EntryView is a scope entry with its derived targets.
type EntryView struct {
	ID                int64
	Key               string // the platform's ID for the entry, if it has one
	Credentials       bool   // the platform hands out test credentials for it
	InScope           bool
	AssetType         string
	PlatformAssetType string
	Identifier        string
	BountyEligible    bool
	MaxSeverity       string
	RewardTier        string
	Instruction       string
	FirstSeenAt       time.Time
	RemovedAt         *time.Time
	// AddedAt is when the entry was added to the program, if known;
	// AddedByPlatform says the date is the platform's rather than when
	// HuntDeck saw it appear.
	AddedAt         *time.Time
	AddedByPlatform bool
	AddedBound      bool // added on or before AddedAt: the platform's history starts there
	CVSS            platform.CVSSRequirements
	Targets         []scope.Target
}

// Program returns one program's details, or ErrNotFound.
func (s *Store) Program(ctx context.Context, platformName, handle string) (*ProgramDetail, error) {
	var d ProgramDetail
	var started, joined, invited, removed, synced, checked, unavailable, failed, hunt sql.NullString
	var firstSeen, lastSeen, rewards, profileJSON, tags string
	var testingKnown bool
	var testing platform.TestingRules
	var collab, cost, splitting, swag, disclosure sql.NullInt64
	err := s.db.R.QueryRowContext(ctx, `
		SELECT id, platform, handle, name, url, private, state, platform_id, offers_bounty, currency, fast_payments,
			safe_harbor, triage_active, open_scope, started_at, joined_at, first_seen_at, last_seen_at, removed_at, scope_synced_at,
			scope_checked_at, scope_unavailable_at, scope_failed_at,policy, COALESCE(rewards, '[]'), COALESCE(profile, ''), hunt_detail, ignored, `+tagsColumn+`,
			testing_known, COALESCE(test_rate_limit, 0), test_no_automation, test_user_agent, test_header, test_platform_email,
			collaboration, industry, country, triage_service, report_cost, bounty_splitting, offers_swag, safe_harbor_level,
			coordinated_disclosure, invite_pending, invited_at, `+requirementColumns+`
		FROM programs p WHERE platform = ? AND handle = ?`, platformName, handle).
		Scan(append([]any{&d.ID, &d.Platform, &d.Handle, &d.Name, &d.URL, &d.Private, &d.State, &d.PlatformID, &d.OffersBounty,
			&d.Currency, &d.FastPayments, &d.SafeHarbor, &d.TriageActive, &d.OpenScope, &started, &joined,
			&firstSeen, &lastSeen, &removed, &synced, &checked, &unavailable, &failed, &d.Policy, &rewards, &profileJSON, &hunt, &d.Ignored, &tags,
			&testingKnown, &testing.RateLimit, &testing.NoAutomation, &testing.UserAgent, &testing.Header, &testing.PlatformEmail,
			&collab, &d.Industry, &d.Country, &d.TriageService, &cost, &splitting, &swag, &d.SafeHarborLevel, &disclosure, &d.InvitePending, &invited},
			d.Requirements.scanTargets()...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.StartedAt, d.JoinedAt, d.InvitedAt = parseTSPtr(started), parseTSPtr(joined), parseTSPtr(invited)
	d.FirstSeenAt, d.LastSeenAt = parseTS(firstSeen), parseTS(lastSeen)
	d.RemovedAt, d.ScopeSyncedAt, d.ScopeUnavailableAt = parseTSPtr(removed), parseTSPtr(synced), parseTSPtr(unavailable)
	d.ScopeCheckedAt = parseTSPtr(checked)
	d.ScopeFailedAt = parseTSPtr(failed)
	d.Tags = splitTags(tags)
	d.Collaboration, d.BountySplitting, d.OffersSwag, d.Disclosure = nullBool(collab), nullBool(splitting), nullBool(swag), nullBool(disclosure)
	d.ReportCost = intPtr(cost)
	if testingKnown {
		d.Testing = &testing
	}
	if d.Hunt, err = parseHunt(hunt); err != nil {
		return nil, err
	}

	rows, err := s.db.R.QueryContext(ctx, `
		SELECT e.id, e.entry_key, e.in_scope, e.asset_type, e.platform_asset_type, e.identifier, e.bounty_eligible, e.max_severity,
			e.reward_tier, e.instruction, e.first_seen_at, e.removed_at, e.added_at, e.platform_created_at IS NOT NULL, e.added_bound,
			e.cvss_confidentiality, e.cvss_integrity, e.cvss_availability, t.kind, t.value, t.host, t.apex
		FROM scope_entries e LEFT JOIN scope_targets t ON t.scope_entry_id = e.id
		WHERE e.program_id = ?
		ORDER BY e.removed_at IS NOT NULL, e.in_scope DESC, e.bounty_eligible DESC, lower(e.identifier), e.id, t.id`, d.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var e EntryView
		var first string
		var rem, added, kind, value, host, apex sql.NullString
		if err := rows.Scan(&e.ID, &e.Key, &e.InScope, &e.AssetType, &e.PlatformAssetType, &e.Identifier, &e.BountyEligible,
			&e.MaxSeverity, &e.RewardTier, &e.Instruction, &first, &rem, &added, &e.AddedByPlatform, &e.AddedBound,
			&e.CVSS.Confidentiality, &e.CVSS.Integrity, &e.CVSS.Availability, &kind, &value, &host, &apex); err != nil {
			return nil, err
		}
		if n := len(d.Entries); n == 0 || d.Entries[n-1].ID != e.ID {
			e.FirstSeenAt, e.RemovedAt, e.AddedAt = parseTS(first), parseTSPtr(rem), parseTSPtr(added)
			d.Entries = append(d.Entries, e)
		}
		if kind.Valid {
			last := &d.Entries[len(d.Entries)-1]
			last.Targets = append(last.Targets, scope.Target{Kind: kind.String, Value: value.String, Host: host.String, Apex: apex.String})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if d.Stats, err = s.UserStatsHistory(ctx, platformName, handle); err != nil {
		return nil, err
	}
	if d.PublicStats, err = s.LatestProgramStats(ctx, d.ID); err != nil {
		return nil, err
	}
	var rewardRows []platform.RewardRow
	if err := json.Unmarshal([]byte(rewards), &rewardRows); err != nil {
		rewardRows = nil
	}
	if d.PublicStats != nil {
		// Platforms whose stats don't carry the bounty table have it from the
		// scope download.
		if len(d.PublicStats.Rewards) == 0 {
			if err := json.Unmarshal([]byte(rewards), &d.PublicStats.Rewards); err != nil {
				return nil, fmt.Errorf("rewards: %w", err)
			}
		}
		if len(rewardRows) == 0 {
			rewardRows = d.PublicStats.Rewards
		}
		for _, id := range d.PublicStats.Profile.CredentialScopes {
			for i := range d.Entries {
				if d.Entries[i].Key == id {
					d.Entries[i].Credentials = true
					d.CredentialAssets = append(d.CredentialAssets, d.Entries[i].Identifier)
				}
			}
		}
	}

	var heldCreds, offeredCredFlag int
	if err := s.db.R.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(CASE WHEN held = 1 AND revoked = 0 THEN 1 ELSE 0 END), 0),
			COALESCE(MAX(CASE WHEN offered = 1 THEN 1 ELSE 0 END), 0)
		FROM test_credentials
		WHERE program_id = ? AND gone_at IS NULL`, d.ID).Scan(&heldCreds, &offeredCredFlag); err != nil {
		return nil, err
	}
	offeredCreds := offeredCredFlag > 0 || profileOffersCreds(profileJSON)

	d.AuthorizedRoots = []string{}
	d.AuthorizedHostsAndPaths = []string{}
	distinctApexes := map[string]bool{}
	wildcardApexes := map[string]bool{}
	wildcardRuleMap := map[string]time.Time{}
	authorizedRootSet := map[string]bool{}
	authorizedHostPathSet := map[string]bool{}
	rawInScope, webEntries, nonWebEntries := 0, 0, 0
	webAPIEntries, stagingWebAPIEntries := 0, 0
	hasSandboxOrAPIScope := false
	knownOldApex := map[string]bool{}
	earliestApex := map[string]time.Time{}
	for _, e := range d.Entries {
		if !e.InScope {
			continue
		}
		for _, t := range e.Targets {
			if t.Apex == "" || (t.Kind != scope.KindWildcard && t.Kind != scope.KindDomain && t.Kind != scope.KindURL) {
				continue
			}
			if e.AddedAt == nil || e.AddedBound {
				knownOldApex[t.Apex] = true
			} else if cur, ok := earliestApex[t.Apex]; !ok || e.AddedAt.Before(cur) {
				earliestApex[t.Apex] = *e.AddedAt
			}
		}
		if e.RemovedAt != nil {
			continue
		}
		rawInScope++
		switch e.AssetType {
		case scope.AssetWildcard, scope.AssetDomain, scope.AssetURL, scope.AssetAPI:
			webEntries++
			if !testability.IsInternalOrNonRoutable(e.AssetType, e.Identifier) &&
				!testability.IsThirdPartyStoreOrRepoHost(e.AssetType, e.Identifier) {
				webAPIEntries++
				if testability.IsStagingOrTestnetTarget(e.AssetType, e.Identifier, e.Instruction) {
					stagingWebAPIEntries++
				}
				if len(e.Targets) > 0 {
					for _, t := range e.Targets {
						if testability.IsInternalOrNonRoutable(t.Kind, t.Value) ||
							testability.IsThirdPartyStoreOrRepoHost(t.Kind, t.Value) {
							continue
						}
						// authorized_roots holds ONLY non-shared wildcard suffixes so
						// path-limited URLs and single subdomains are never widened to
						// a whole root domain.
						if t.Kind == scope.KindWildcard {
							if suffix := normalizeWildcardSuffix(t.Value); suffix != "" && !testability.IsSharedMultiTenantApex(suffix) {
								authorizedRootSet[suffix] = true
							}
						}
						if hp := canonicalAuthorizedTarget(t.Kind, t.Value); hp != "" {
							authorizedHostPathSet[hp] = true
						}
					}
				} else {
					if e.AssetType == scope.AssetWildcard {
						if suffix := normalizeWildcardSuffix(e.Identifier); suffix != "" && !testability.IsSharedMultiTenantApex(suffix) {
							authorizedRootSet[suffix] = true
						}
					}
					if hp := canonicalAuthorizedTarget(e.AssetType, e.Identifier); hp != "" {
						authorizedHostPathSet[hp] = true
					}
				}
			}
		default:
			nonWebEntries++
		}
		if isSandboxOrAPIEntry(e.AssetType, e.Identifier, e.Instruction) {
			hasSandboxOrAPIScope = true
		}
		for _, t := range e.Targets {
			if t.Kind == scope.KindWildcard && t.Value != "" {
				if suffix := normalizeWildcardSuffix(t.Value); suffix != "" {
					var at time.Time
					if e.AddedAt != nil && !e.AddedBound {
						at = *e.AddedAt
					}
					if cur, ok := wildcardRuleMap[suffix]; !ok || (!cur.IsZero() && (at.IsZero() || at.Before(cur))) {
						wildcardRuleMap[suffix] = at
					}
				}
			}
			if t.Apex == "" {
				continue
			}
			if t.Kind == scope.KindWildcard || t.Kind == scope.KindDomain || t.Kind == scope.KindURL {
				distinctApexes[t.Apex] = true
			}
			if t.Kind == scope.KindWildcard {
				wildcardApexes[t.Apex] = true
			}
		}
	}
	wildcardRules := make([]wildcardRule, 0, len(wildcardRuleMap))
	for suffix, at := range wildcardRuleMap {
		wildcardRules = append(wildcardRules, wildcardRule{suffix: suffix, addedAt: at})
	}
	d.EffectiveInScope = testability.EffectiveInScope(rawInScope, len(distinctApexes), len(wildcardApexes), webEntries, nonWebEntries)
	if len(authorizedRootSet) > 0 {
		d.AuthorizedRoots = make([]string, 0, len(authorizedRootSet))
		for root := range authorizedRootSet {
			d.AuthorizedRoots = append(d.AuthorizedRoots, root)
		}
		sort.Strings(d.AuthorizedRoots)
	}
	if len(authorizedHostPathSet) > 0 {
		d.AuthorizedHostsAndPaths = make([]string, 0, len(authorizedHostPathSet))
		for hp := range authorizedHostPathSet {
			d.AuthorizedHostsAndPaths = append(d.AuthorizedHostsAndPaths, hp)
		}
		sort.Strings(d.AuthorizedHostsAndPaths)
	}
	d.StagingOnlyScope = webAPIEntries > 0 && stagingWebAPIEntries == webAPIEntries
	now := s.Now()
	cutoff90d := now.AddDate(0, 0, -90)
	newRootApexes := map[string]bool{}
	for _, e := range d.Entries {
		if !e.InScope || e.RemovedAt != nil || e.AddedAt == nil || e.AddedBound || e.AddedAt.Before(cutoff90d) {
			continue
		}
		for _, t := range e.Targets {
			if t.Apex == "" || (t.Kind != scope.KindWildcard && t.Kind != scope.KindDomain && t.Kind != scope.KindURL) {
				continue
			}
			if !knownOldApex[t.Apex] && !earliestApex[t.Apex].Before(*e.AddedAt) {
				covered := isCoveredByWildcard(wildcardRules, t.Kind, t.Value, *e.AddedAt)
				if qualifiesAsNewRoot(t.Kind, t.Value, t.Apex, covered) {
					newRootApexes[t.Apex] = true
				}
			}
		}
	}
	d.NewRoots90d = len(newRootApexes)

	fortress := false
	if d.PublicStats != nil {
		ps := d.PublicStats
		statsFresh := !ps.CapturedAt.IsZero() && !ps.CapturedAt.After(now) && !ps.CapturedAt.Before(now.AddDate(0, 0, -7))
		if statsFresh {
			validSat := validSaturationCountPtrs(ps.RewardedReports, ps.ResolvedReports, ps.AcceptedReports, ps.KnownIssuesUnique)
			hc := maxIntPtr(ps.Hunters, ps.HackersThanked, ps.Hunters90d)
			r90 := reports90dFromPtrs(ps.ReportsLast90d, ps.ReportsLast7d, ps.ReportsThisMonth)
			fortress = isFortress(d.Private, validSat, hc, r90, d.EffectiveInScope, ps.BountiesPaid, ps.Currency)
			if ps.BountiesPaidLast90d != nil && finiteQueueValue(*ps.BountiesPaidLast90d) && *ps.BountiesPaidLast90d > 0 {
				d.VerifiedPayout90d = true
			}
		}
	}
	if !d.VerifiedPayout90d {
		var hasPaid int
		if err := s.db.R.QueryRowContext(ctx, `
			SELECT CASE WHEN EXISTS (
				SELECT 1 FROM accepted_reports
				WHERE program_id = ?1 AND before_window = 0 AND accepted_at >= ?2 AND accepted_at <= ?3 AND bounty > 0
			) OR EXISTS (
				SELECT 1 FROM resolved_reports
				WHERE program_id = ?1 AND resolved_at >= ?2 AND resolved_at <= ?3 AND bounty > 0
			) THEN 1 ELSE 0 END`, d.ID, ts(cutoff90d), ts(now)).Scan(&hasPaid); err != nil {
			return nil, err
		}
		d.VerifiedPayout90d = hasPaid > 0
	}

	var myTotal, myValid int
	if err := s.db.R.QueryRowContext(ctx, `
		SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN r.state IN ('accepted', 'resolved', 'accepted_risk') THEN 1 ELSE 0 END), 0)
		FROM my_reports r
		WHERE r.gone_at IS NULL
			AND r.state NOT IN ('new', 'triaged', '')
			AND (r.program_id = ?1 OR ((r.program_id IS NULL OR r.program_id = 0) AND r.platform = ?2 AND r.program_handle <> '' AND lower(r.program_handle) = lower(?3)))`,
		d.ID, d.Platform, d.Handle).Scan(&myTotal, &myValid); err != nil {
		return nil, err
	}
	var usTotal, usValid sql.NullInt64
	if err := s.db.R.QueryRowContext(ctx, `
		SELECT reports, valid_reports FROM program_user_stats
		WHERE program_id = ?1 AND captured_at <= ?2
		ORDER BY captured_at DESC LIMIT 1`, d.ID, ts(now)).Scan(&usTotal, &usValid); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	hasUS := usTotal.Valid && usValid.Valid && usTotal.Int64 > 0 && usValid.Int64 >= 0 && usValid.Int64 <= usTotal.Int64
	if myTotal > 0 && (!hasUS || myTotal >= int(usTotal.Int64)) {
		d.ZeroValidHistory = myValid == 0
	} else if hasUS {
		d.ZeroValidHistory = usValid.Int64 == 0
	}

	researcherStats, err := readQueueResearcherStats(ctx, s.db.R)
	if err != nil {
		return nil, err
	}
	var reportQuotaExhausted, idVerifiedMet, idVerifiedUnmet, signalMet, signalUnmet bool
	if rs, ok := researcherStats[d.Platform]; ok {
		if rs.RemainingReports != nil && *rs.RemainingReports <= 0 {
			reportQuotaExhausted = true
		}
		if d.Requirements.IDVerified && rs.Verified != nil {
			if *rs.Verified {
				idVerifiedMet = true
			} else {
				idVerifiedUnmet = true
			}
		}
		if d.Requirements.MinSignal != nil && *d.Requirements.MinSignal > 0 && finiteQueueValue(*d.Requirements.MinSignal) {
			if rs.SubjectToSignalReq != nil && !*rs.SubjectToSignalReq {
				signalMet = true
			} else {
				var sig *float64
				if rs.PastYear.Signal != nil {
					sig = rs.PastYear.Signal
				} else if rs.AllTime.Signal != nil {
					sig = rs.AllTime.Signal
				}
				if sig != nil && finiteQueueValue(*sig) {
					if *sig >= *d.Requirements.MinSignal {
						signalMet = true
					} else {
						signalUnmet = true
					}
				}
			}
		}
	}
	hardReqUnmet := d.Requirements.Cleared || d.Requirements.Application || d.Requirements.EEA || idVerifiedUnmet || signalUnmet || reportQuotaExhausted
	topTableUSD, tableKnown := rewardTableTopUSD(rewardRows, d.Currency)
	d.Testability = testability.Assess(testability.ProgramInput{
		Platform:             d.Platform,
		OffersBounty:         d.OffersBounty,
		TopTableUSD:          topTableUSD,
		TableKnown:           tableKnown,
		PolicyText:           programPolicyText(d.Policy, profileJSON),
		NoAutomationFlag:     testingKnown && testing.NoAutomation,
		HeldCredAccounts:     heldCreds,
		OfferedCreds:         offeredCreds,
		PlatformEmailFlag:    testingKnown && testing.PlatformEmail,
		HasSandboxOrAPIScope: hasSandboxOrAPIScope,
		NewRoots90d:          d.NewRoots90d,
		Fortress:             fortress,
		HardReqUnmet:         hardReqUnmet,
	})
	d.ArtexReady, err = s.programDetailArtexReady(ctx, &d, rewardRows, testingKnown, heldCreds, offeredCreds, fortress,
		reportQuotaExhausted, idVerifiedMet, idVerifiedUnmet, signalMet, signalUnmet,
		wildcardRules, knownOldApex, earliestApex, cutoff90d, now)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// canonicalAuthorizedTarget formats one live in-scope target preserving host
// and path constraints so URL-level scopes never widen to an entire apex.
func canonicalAuthorizedTarget(kind, value string) string {
	if testability.IsInternalOrNonRoutable(kind, value) || testability.IsThirdPartyStoreOrRepoHost(kind, value) {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case scope.KindWildcard:
		if suffix := normalizeWildcardSuffix(value); suffix != "" {
			return "*." + suffix
		}
		return ""
	case scope.KindDomain:
		return normalizeHostForWildcard(value)
	case scope.KindURL, scope.AssetAPI:
		host := normalizeHostForWildcard(value)
		if host == "" {
			return ""
		}
		rest := strings.TrimSpace(value)
		if i := strings.Index(rest, "://"); i >= 0 {
			rest = rest[i+3:]
		}
		if qIdx := strings.IndexAny(rest, "?#"); qIdx >= 0 {
			rest = rest[:qIdx]
		}
		path := ""
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			path = rest[j:]
		}
		if path == "" || path == "/" {
			return host
		}
		if path != "/*" {
			path = strings.TrimRight(path, "/")
		}
		if path == "" {
			return host
		}
		return host + path
	default:
		return ""
	}
}

// programDetailArtexReady evaluates d against the exact same
// huntqueue.IsArtexReady gate used by the queue, returning true when any live
// in-scope target of d passes.
func (s *Store) programDetailArtexReady(
	ctx context.Context,
	d *ProgramDetail,
	rewardRows []platform.RewardRow,
	testingKnown bool,
	heldCreds int,
	offeredCreds bool,
	fortress bool,
	reportQuotaExhausted, idVerifiedMet, idVerifiedUnmet, signalMet, signalUnmet bool,
	wildcardRules []wildcardRule,
	knownOldApex map[string]bool,
	earliestApex map[string]time.Time,
	cutoff90d, now time.Time,
) (bool, error) {
	// Fast exit: removed, closed, paused, ignored, pending invite, or unknown state can never be ARTEX-ready.
	if d.RemovedAt != nil || d.Ignored || d.InvitePending || d.State != platform.StateOpen || d.ScopeUnavailableAt != nil {
		return false, nil
	}
	var reqMinSignal float64
	if d.Requirements.MinSignal != nil {
		reqMinSignal = *d.Requirements.MinSignal
	}
	qp := &queueProgram{
		QueueInput: QueueInput{
			ProgramID:             d.ID,
			ProgramPays:           d.OffersBounty,
			Platform:              d.Platform,
			Handle:                d.Handle,
			Name:                  d.Name,
			InScope:               0,
			EffectiveInScope:      d.EffectiveInScope,
			NeedsCreds:            offeredCreds && heldCreds == 0,
			NoAutomation:          (testingKnown && d.Testing != nil && d.Testing.NoAutomation) || d.Testability.PolicyNoAutomation,
			AccessKnown:           d.Requirements.Known && testingKnown,
			NeedsAccessReview:     reqMinSignal > 0 || d.Requirements.IDVerified || d.Requirements.Cleared || d.Requirements.Application || d.Requirements.EEA,
			ReqMinSignal:          reqMinSignal,
			ReqIDVerified:         d.Requirements.IDVerified,
			ReqCleared:            d.Requirements.Cleared,
			ReqApplication:        d.Requirements.Application,
			ReqEEA:                d.Requirements.EEA,
			AccountPolicyKnown:    d.Testability.PolicyKnown,
			AuthTestingBanned:     d.Testability.AuthTestingBanned,
			AIAgentsBanned:        d.Testability.AIAgentsBanned,
			TemporaryBountyPause:  d.Testability.TemporaryBountyPause,
			CaptchaOrBotBlock:     d.Testability.CaptchaOrBotBlock,
			HeldCredAccounts:      heldCreds,
			SelfSignup:            d.Testability.SelfSignupMentioned,
			PhoneOrOTPRequired:    d.Testability.PhoneOrOTPRequired,
			ManualCouponOrRequest: d.Testability.ManualCouponOrRequest,
			PaidPlanRequired:      d.Testability.PaidPlanRequired,
			SandboxOrAPIDocs:      d.Testability.SandboxOrAPIDocs,
			StagingOnlyProgram:    d.StagingOnlyScope,
			VerifiedPayout90d:     d.VerifiedPayout90d,
			Fortress:              fortress,
		},
		OffersBounty: d.OffersBounty,
		Currency:     d.Currency,
		Rewards:      rewardRows,
	}
	var bountyMax sql.NullFloat64
	if err := s.db.R.QueryRowContext(ctx, `SELECT bounty_max FROM programs WHERE id = ?`, d.ID).Scan(&bountyMax); err != nil {
		return false, err
	}
	qp.Ceiling = bountyMax

	var acceptedSinceStr, acceptedSyncedStr sql.NullString
	var resolutionsSynced bool
	if err := s.db.R.QueryRowContext(ctx, `
		SELECT accepted_since, accepted_synced_at,
			(resolutions_synced_at IS NOT NULL AND EXISTS (SELECT 1 FROM resolved_reports WHERE program_id = p.id))
		FROM programs p WHERE p.id = ?`, d.ID).Scan(&acceptedSinceStr, &acceptedSyncedStr, &resolutionsSynced); err != nil {
		return false, err
	}

	var paidAccepted90d, resolved90d int
	var shownBounties90d float64
	if err := s.db.R.QueryRowContext(ctx, `
		SELECT
			COALESCE((SELECT SUM(CASE WHEN COALESCE(priority, 0) < 5 THEN 1 ELSE 0 END) FROM accepted_reports WHERE program_id = ?1 AND before_window = 0 AND accepted_at >= ?2 AND accepted_at <= ?3), 0),
			COALESCE((SELECT COUNT(*) FROM resolved_reports WHERE program_id = ?1 AND resolved_at >= ?2 AND resolved_at <= ?3), 0) +
			COALESCE((SELECT COUNT(*) FROM disclosed_reports WHERE program_id = ?1 AND disclosed_at >= ?2 AND disclosed_at <= ?3), 0),
			COALESCE((SELECT SUM(CASE WHEN bounty > 0 THEN bounty ELSE 0 END) FROM accepted_reports WHERE program_id = ?1 AND before_window = 0 AND accepted_at >= ?2 AND accepted_at <= ?3), 0) +
			COALESCE((SELECT SUM(CASE WHEN bounty > 0 THEN bounty ELSE 0 END) FROM resolved_reports WHERE program_id = ?1 AND resolved_at >= ?2 AND resolved_at <= ?3), 0)`,
		d.ID, ts(cutoff90d), ts(now)).Scan(&paidAccepted90d, &resolved90d, &shownBounties90d); err != nil {
		return false, err
	}

	statsFresh := false
	if d.PublicStats != nil {
		ps := d.PublicStats
		statsFresh = !ps.CapturedAt.IsZero() && !ps.CapturedAt.After(now) && now.Sub(ps.CapturedAt) <= 7*24*time.Hour
		if statsFresh {
			qp.StatsCurrency = ps.Currency
			if avg, ok := avgBountyMid(sql.NullFloat64{Float64: valOrZero(ps.AvgBountyLow), Valid: ps.AvgBountyLow != nil},
				sql.NullFloat64{Float64: valOrZero(ps.AvgBountyHigh), Valid: ps.AvgBountyHigh != nil}); ok {
				qp.AvgBounty = sql.NullFloat64{Float64: avg, Valid: true}
			}
			r90 := reports90dFromPtrs(ps.ReportsLast90d, ps.ReportsLast7d, ps.ReportsThisMonth)
			if r90 > 0 || ps.ReportsLast90d != nil || ps.ReportsLast7d != nil || ps.ReportsThisMonth != nil {
				qp.reportsKnown = true
				qp.Reports90d = r90
			}
			if ps.Hunters != nil || ps.HackersThanked != nil || ps.Hunters90d != nil {
				if hc := maxIntPtr(ps.Hunters, ps.HackersThanked, ps.Hunters90d); hc >= 0 {
					qp.huntersKnown = true
					qp.HuntersCount = hc
				}
			}
			if ps.TotalReports != nil && *ps.TotalReports >= 15 && ps.AcceptedReports != nil && float64(*ps.AcceptedReports)/float64(*ps.TotalReports) < 0.12 {
				qp.LowAcceptanceYield = true
			}
		}
	}
	if qp.reportsKnown && qp.Reports90d >= 50 && resolutionsSynced && float64(resolved90d)/float64(qp.Reports90d) < 0.12 {
		qp.LowAcceptanceYield = true
	}
	if d.OffersBounty {
		mature := d.StartedAt == nil || d.StartedAt.IsZero() || now.Sub(*d.StartedAt) > 30*24*time.Hour
		if mature {
			positivePaid90d := statsFresh && d.PublicStats != nil && d.PublicStats.BountiesPaidLast90d != nil &&
				finiteQueueValue(*d.PublicStats.BountiesPaidLast90d) && *d.PublicStats.BountiesPaidLast90d > 0
			zeroStatsPaid90d := statsFresh && d.PublicStats != nil && d.PublicStats.BountiesPaidLast90d != nil &&
				finiteQueueValue(*d.PublicStats.BountiesPaidLast90d) && *d.PublicStats.BountiesPaidLast90d == 0
			acceptedSince := parseQueueTS(acceptedSinceStr.String)
			acceptedSynced := parseQueueTS(acceptedSyncedStr.String)
			fullWindow := !acceptedSince.IsZero() && !acceptedSince.After(cutoff90d)
			acceptedFresh := !acceptedSynced.IsZero() && !acceptedSynced.After(now) && !acceptedSynced.Before(now.AddDate(0, 0, -7))
			if zeroStatsPaid90d || (!positivePaid90d && fullWindow && acceptedFresh && paidAccepted90d == 0 && shownBounties90d == 0) {
				qp.ZeroRecentPayout = true
			}
		}
	}

	if d.ZeroValidHistory {
		qp.SubmittedTotal = 1
		qp.ValidReports = 0
	}

	qp.ReportQuotaExhausted = reportQuotaExhausted
	qp.IDVerifiedMet = idVerifiedMet
	qp.IDVerifiedUnmet = idVerifiedUnmet
	qp.SignalMet = signalMet
	qp.SignalUnmet = signalUnmet

	type groupedTarget struct {
		kind, value, apex string
		addedAt           time.Time
		addedBound        bool
		entries           []queueScopeEvidence
	}
	groups := map[queueTargetKey]*groupedTarget{}
	inScopeCount := 0
	for _, e := range d.Entries {
		if !e.InScope || e.RemovedAt != nil {
			continue
		}
		inScopeCount++
		ev := queueScopeEvidence{
			Identifier:  e.Identifier,
			Severity:    e.MaxSeverity,
			RewardTier:  e.RewardTier,
			Bounty:      e.BountyEligible,
			Instruction: e.Instruction,
		}
		var addedAt time.Time
		if e.AddedAt != nil {
			addedAt = *e.AddedAt
		}
		add := func(kind, value, apex string) {
			if kind == "" || value == "" {
				return
			}
			k := queueTargetKey{ProgramID: d.ID, Kind: kind, Value: value}
			g, ok := groups[k]
			if !ok {
				g = &groupedTarget{kind: kind, value: value, apex: apex, addedAt: addedAt, addedBound: e.AddedBound}
				groups[k] = g
			}
			g.entries = append(g.entries, ev)
		}
		if len(e.Targets) > 0 {
			for _, t := range e.Targets {
				add(t.Kind, t.Value, t.Apex)
			}
		} else if e.AssetType == scope.AssetAndroid || e.AssetType == scope.AssetIOS {
			add(e.AssetType, e.Identifier, "")
		}
	}
	qp.InScope = inScopeCount
	for _, g := range groups {
		cand := qp.QueueInput
		cand.Kind, cand.Value, cand.Apex = g.kind, g.value, g.apex
		cand.AddedAt = g.addedAt
		cand.PayoutUSD, cand.TypicalPayoutUSD, cand.PayoutKnown, cand.BountyEligible, cand.HighOnlyTiers, cand.PayoutBasis = queueReward(qp, g.value, g.entries)
		cand.BountyKnown = true
		cand.InternalNetwork = testability.IsInternalOrNonRoutable(g.kind, g.value)
		cand.ThirdPartySurface = testability.IsThirdPartyStoreOrRepoHost(g.kind, g.value)
		cand.CoveredByWildcard = isCoveredByWildcard(wildcardRules, g.kind, g.value, g.addedAt)
		cand.NewRoot = !g.addedBound && !g.addedAt.IsZero() && !g.addedAt.Before(cutoff90d) &&
			g.apex != "" && !knownOldApex[g.apex] && !earliestApex[g.apex].Before(g.addedAt) &&
			qualifiesAsNewRoot(g.kind, g.value, g.apex, cand.CoveredByWildcard)
		allShard := len(g.entries) > 0
		allStaging := len(g.entries) > 0
		allWS := len(g.entries) > 0
		anyRich := false
		for _, e := range g.entries {
			if !testability.IsRegionalShard(g.value, e.Instruction) {
				allShard = false
			}
			if !testability.IsStagingOrTestnetTarget(g.kind, g.value, e.Instruction) {
				allStaging = false
			}
			if !testability.IsWebSocketOnly(g.kind, g.value, e.Instruction) {
				allWS = false
			}
			if testability.IsRichBusinessSurface(g.kind, g.value, e.Instruction) {
				anyRich = true
			}
		}
		cand.RegionalShard = allShard
		cand.StagingOrTestnet = allStaging
		cand.StaticOrContent = testability.IsStaticOrContentURL(g.kind, g.value)
		cand.WebSocketOnly = allWS
		cand.RichBusinessSurface = anyRich && !allShard && !cand.InternalNetwork && !cand.ThirdPartySurface && !cand.StaticOrContent && !cand.WebSocketOnly
		if huntqueue.IsArtexReady(cand.ScoringInputs(now)) {
			return true, nil
		}
	}
	return false, nil
}

func valOrZero(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}
