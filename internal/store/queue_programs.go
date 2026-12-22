package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/mdpsec/huntdeck/internal/platform"
	"github.com/mdpsec/huntdeck/internal/testability"
)

type queueReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type queueProgram struct {
	QueueInput
	OffersBounty    bool
	Currency        string
	StatsCurrency   string
	Ceiling         sql.NullFloat64
	AvgBounty       sql.NullFloat64
	Rewards         []platform.RewardRow
	reportsKnown    bool
	reports90dVal   float64
	huntersKnown    bool
	saturationKnown bool
}

// Read expensive aggregates once per program, not once per candidate target.
// All time windows use the caller's cutoff, including same-day acceptance.
func (s *Store) queuePrograms(ctx context.Context, now time.Time, reader queueReader) (map[int64]*queueProgram, map[int64][]wildcardRule, map[queueTargetKey]bool, error) {
	researcherStats, err := readQueueResearcherStats(ctx, reader)
	if err != nil {
		return nil, nil, nil, err
	}
	myReports, err := readQueueMyReports(ctx, reader)
	if err != nil {
		return nil, nil, nil, err
	}
	hunterProfile, err := readQueueHunterProfile(ctx, reader)
	if err != nil {
		return nil, nil, nil, err
	}
	surfaceAggs, wildcardRules, err := readScopeSurfaceAggs(ctx, reader)
	if err != nil {
		return nil, nil, nil, err
	}
	credAggs, err := readCredStateAggs(ctx, reader)
	if err != nil {
		return nil, nil, nil, err
	}
	newRootTargets, err := readQueueNewRootTargets(ctx, now.AddDate(0, 0, -90), wildcardRules, reader)
	if err != nil {
		return nil, nil, nil, err
	}

	const query = `WITH accept_days AS (
 SELECT program_id, julianday(accepted_at)-julianday(submitted_at) AS days
 FROM accepted_reports WHERE submitted_at IS NOT NULL AND accepted_at >= ?1 AND accepted_at <= ?2
 AND julianday(accepted_at) >= julianday(submitted_at)),
 accepted AS (SELECT program_id,days,ROW_NUMBER() OVER(PARTITION BY program_id ORDER BY days) AS rn,
 COUNT(*) OVER(PARTITION BY program_id) AS n FROM accept_days),
 speeds AS (SELECT program_id,AVG(days) AS days,MAX(n) AS n FROM accepted WHERE rn IN ((n+1)/2,(n+2)/2) GROUP BY program_id),
 disclosed AS (SELECT program_id,COUNT(*) AS n FROM disclosed_reports WHERE disclosed_at >= ?3 AND disclosed_at <= ?2 GROUP BY program_id),
 scopes AS (SELECT program_id,COUNT(*) AS n FROM scope_entries WHERE in_scope=1 AND removed_at IS NULL GROUP BY program_id),
 flips AS (SELECT program_id,COUNT(*) AS n FROM changes WHERE kind='state_changed' AND occurred_at>=?4 AND occurred_at<=?2 GROUP BY program_id),
 paid_acc AS (
  SELECT program_id,
   SUM(CASE WHEN COALESCE(priority, 0) < 5 THEN 1 ELSE 0 END) AS paid_n,
   COALESCE(SUM(CASE WHEN bounty > 0 THEN bounty ELSE 0 END), 0) AS shown_bounty
  FROM accepted_reports
  WHERE before_window = 0 AND accepted_at >= ?1 AND accepted_at <= ?2
  GROUP BY program_id),
 res_bounties AS (
  SELECT program_id,
   COUNT(*) AS total_n,
   SUM(CASE WHEN resolved_at >= ?1 AND resolved_at <= ?2 THEN 1 ELSE 0 END) AS resolved_90d,
   COALESCE(SUM(CASE WHEN resolved_at >= ?1 AND resolved_at <= ?2 AND bounty > 0 THEN bounty ELSE 0 END), 0) AS shown_bounty
  FROM resolved_reports
  GROUP BY program_id),
 disc_90 AS (
  SELECT program_id, COUNT(*) AS n
  FROM disclosed_reports
  WHERE disclosed_at >= ?1 AND disclosed_at <= ?2
  GROUP BY program_id)
 SELECT p.id,p.platform,p.handle,p.name,p.private,p.offers_bounty,p.currency,p.bounty_max,p.rewards,p.hunt_detail,
 hs.score,hs.fresh_weighted,hs.fresh,sp.days,COALESCE(sp.n,0),COALESCE(d.n,0),p.disclosures_synced_at,
 COALESCE(sc.n,0),COALESCE(f.n,0),p.test_no_automation,p.testing_known,p.test_platform_email,(p.req_known AND p.testing_known),
 (COALESCE(p.req_min_signal,0)>0 OR p.req_id_verified OR p.req_cleared OR p.req_application OR p.req_eea),
 COALESCE(p.req_min_signal,0),p.req_id_verified,p.req_cleared,p.req_application,p.req_eea,
 us.reports,us.valid_reports,
 p.started_at,p.accepted_since,p.accepted_synced_at,(p.resolutions_synced_at IS NOT NULL AND COALESCE(rb.total_n,0)>0),
 COALESCE(pa.paid_n,0),COALESCE(rb.resolved_90d,0)+COALESCE(d90.n,0),COALESCE(pa.shown_bounty,0)+COALESCE(rb.shown_bounty,0),
 CASE WHEN json_valid(p.profile) THEN COALESCE(json_array_length(p.profile,'$.standards_exclusions'),0) ELSE 0 END,
 p.policy,p.profile,
 ps.captured_at,COALESCE(ps.currency,''),COALESCE(ps.rewards,''),ps.bounties_paid,ps.bounties_paid_90d,ps.avg_bounty_low,ps.avg_bounty_high,
 ps.triage_hours,ps.validation_hours,ps.first_response_hours,
 ps.reports_90d,ps.reports_7d,ps.reports_month,
 ps.hunters,ps.hackers_thanked,ps.hunters_90d,
 ps.rewarded_reports,ps.resolved_reports,ps.accepted_reports,ps.total_reports,ps.known_issues_unique
 FROM programs p
 LEFT JOIN hunt_scores hs ON hs.program_id=p.id AND hs.day=(SELECT MAX(day) FROM hunt_scores WHERE program_id=p.id AND day<=?5)
 LEFT JOIN speeds sp ON sp.program_id=p.id LEFT JOIN disclosed d ON d.program_id=p.id
 LEFT JOIN scopes sc ON sc.program_id=p.id LEFT JOIN flips f ON f.program_id=p.id
 LEFT JOIN paid_acc pa ON pa.program_id=p.id LEFT JOIN res_bounties rb ON rb.program_id=p.id
 LEFT JOIN disc_90 d90 ON d90.program_id=p.id
 LEFT JOIN program_user_stats us ON us.program_id=p.id AND us.captured_at=(SELECT MAX(captured_at) FROM program_user_stats WHERE program_id=p.id AND captured_at<=?2)
 LEFT JOIN program_public_stats ps ON ps.program_id=p.id AND ps.captured_at=p.stats_at
 WHERE ` + queueProgramLiveSQL + ` AND EXISTS(SELECT 1 FROM target_scores ts WHERE ts.program_id=p.id AND ` + queueTargetLiveSQL + `)
 ORDER BY p.id`
	rows, err := reader.QueryContext(ctx, query, ts(now.AddDate(0, 0, -90)), ts(now), ts(now.AddDate(0, 0, -365)), ts(now.AddDate(0, 0, -30)), now.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]*queueProgram{}
	for rows.Next() {
		p := new(queueProgram)
		var rewards, detail, disclosedAt, policy, profileJSON sql.NullString
		var startedAtStr, acceptedSinceStr, acceptedSyncedStr, statsCapturedAt, statsCurrency, statsRewards sql.NullString
		var score, freshWeighted, fresh, speed sql.NullFloat64
		var paidTotal, paid90d, avgLow, avgHigh, triageHours, validationHours, firstRespHours sql.NullFloat64
		var total, valid, r90, r7, rMonth, hunters, thanked, hunters90, rewardedRep, resolvedRep, accTotal, totalRep, knownUnique sql.NullInt64
		var speedCount, paidAccepted90d, resolved90d int
		var private, testingKnown, platformEmail, resolutionsSynced bool
		var shownBounties90d float64
		if err := rows.Scan(&p.ProgramID, &p.Platform, &p.Handle, &p.Name, &private, &p.OffersBounty, &p.Currency, &p.Ceiling, &rewards, &detail,
			&score, &freshWeighted, &fresh, &speed, &speedCount, &p.Disclosed365, &disclosedAt, &p.InScope, &p.Flips, &p.NoAutomation, &testingKnown, &platformEmail, &p.AccessKnown, &p.NeedsAccessReview,
			&p.ReqMinSignal, &p.ReqIDVerified, &p.ReqCleared, &p.ReqApplication, &p.ReqEEA, &total, &valid,
			&startedAtStr, &acceptedSinceStr, &acceptedSyncedStr, &resolutionsSynced, &paidAccepted90d, &resolved90d, &shownBounties90d,
			&p.StandardsExclusions, &policy, &profileJSON,
			&statsCapturedAt, &statsCurrency, &statsRewards, &paidTotal, &paid90d, &avgLow, &avgHigh,
			&triageHours, &validationHours, &firstRespHours,
			&r90, &r7, &rMonth, &hunters, &thanked, &hunters90,
			&rewardedRep, &resolvedRep, &accTotal, &totalRep, &knownUnique); err != nil {
			return nil, nil, nil, err
		}
		p.ProgramPays = p.OffersBounty
		p.ProgramValue, p.ProgramKnown = queueQuality(detail.String, score, freshWeighted, fresh)
		_ = json.Unmarshal([]byte(rewards.String), &p.Rewards)
		if len(p.Rewards) == 0 && statsRewards.String != "" {
			_ = json.Unmarshal([]byte(statsRewards.String), &p.Rewards)
		}

		cred := credAggs[p.ProgramID]
		offeredCreds := cred.offered || profileOffersCreds(profileJSON.String)
		p.HeldCredAccounts = cred.heldAccounts
		p.NeedsCreds = offeredCreds && cred.heldAccounts == 0

		statsAt := parseQueueTS(statsCapturedAt.String)
		statsFresh := !statsAt.IsZero() && !statsAt.After(now) && !statsAt.Before(now.AddDate(0, 0, -7))

		// Multi-source speed: accepted_reports median first, then fresh public stats.
		if speedCount > 0 && speed.Valid && finiteQueueValue(speed.Float64) && speed.Float64 >= 0 {
			p.SpeedKnown = true
			p.SpeedDays = speed.Float64
			p.SpeedBasis = "accepted"
		} else if statsFresh {
			switch {
			case triageHours.Valid && finiteQueueValue(triageHours.Float64) && triageHours.Float64 >= 0:
				p.SpeedKnown = true
				p.SpeedDays = triageHours.Float64 / 24
				p.SpeedBasis = "triage"
			case validationHours.Valid && finiteQueueValue(validationHours.Float64) && validationHours.Float64 >= 0:
				p.SpeedKnown = true
				p.SpeedDays = validationHours.Float64 / 24
				p.SpeedBasis = "validation"
			case firstRespHours.Valid && finiteQueueValue(firstRespHours.Float64) && firstRespHours.Float64 >= 0:
				p.SpeedKnown = true
				p.SpeedDays = firstRespHours.Float64 / 24
				p.SpeedBasis = "first_response"
			}
		}

		synced := parseQueueTS(disclosedAt.String)
		p.DisclosuresKnown = !synced.IsZero() && !synced.After(now) && !synced.Before(now.AddDate(0, 0, -30))

		surf := surfaceAggs[p.ProgramID]
		p.EffectiveInScope = testability.EffectiveInScope(p.InScope, surf.distinctApexes, surf.wildcardApexes, surf.webEntries, surf.nonWebEntries)
		p.StagingOnlyProgram = surf.stagingOnly

		var paidTotalPtr *float64
		if statsFresh {
			p.StatsCurrency = statsCurrency.String
			paidTotalPtr = floatPtr(paidTotal)
			if avg, ok := avgBountyMid(avgLow, avgHigh); ok {
				p.AvgBounty = sql.NullFloat64{Float64: avg, Valid: true}
			}
			switch {
			case r90.Valid && r90.Int64 >= 0:
				p.reportsKnown = true
				p.Reports90d = int(r90.Int64)
				p.reports90dVal = float64(r90.Int64)
			case r7.Valid && r7.Int64 >= 0:
				p.reportsKnown = true
				p.reports90dVal = float64(r7.Int64) * 90.0 / 7.0
				p.Reports90d = int(math.Round(p.reports90dVal))
			case rMonth.Valid && rMonth.Int64 >= 0:
				p.reportsKnown = true
				p.reports90dVal = float64(rMonth.Int64) * 3.0
				p.Reports90d = int(rMonth.Int64) * 3
			}
			hc := maxIntPtr(intPtr(hunters), intPtr(thanked), intPtr(hunters90))
			if hunters.Valid || thanked.Valid || hunters90.Valid {
				if hc >= 0 {
					p.huntersKnown = true
					p.HuntersCount = hc
				}
			}
			if knownUnique.Valid && knownUnique.Int64 >= 0 {
				p.saturationKnown = true
				p.KnownIssuesUnique = int(knownUnique.Int64)
			}
			validSat := validSaturationCountPtrs(intPtr(rewardedRep), intPtr(resolvedRep), intPtr(accTotal), intPtr(knownUnique))
			p.Fortress = isFortress(private, validSat, hc, p.Reports90d, p.EffectiveInScope, paidTotalPtr, p.StatsCurrency)
			if totalRep.Valid && totalRep.Int64 >= 15 && accTotal.Valid && float64(accTotal.Int64)/float64(totalRep.Int64) < 0.12 {
				p.LowAcceptanceYield = true
			}
		}
		if p.reportsKnown && p.Reports90d >= 50 && resolutionsSynced && float64(resolved90d)/float64(p.Reports90d) < 0.12 {
			p.LowAcceptanceYield = true
		}

		positivePaid90d := statsFresh && paid90d.Valid && finiteQueueValue(paid90d.Float64) && paid90d.Float64 > 0
		acceptedSynced := parseQueueTS(acceptedSyncedStr.String)
		acceptedFresh := !acceptedSynced.IsZero() && !acceptedSynced.After(now) && !acceptedSynced.Before(now.AddDate(0, 0, -7))
		// Positive paid reports within [now-90d, now] are valid evidence of a
		// recent payout regardless of sync age, matching ProgramDetail.VerifiedPayout90d.
		// Sync freshness is still required below to assert ZeroRecentPayout.
		p.VerifiedPayout90d = positivePaid90d || shownBounties90d > 0

		// ZeroRecentPayout on mature paying programs.
		if p.OffersBounty {
			startedAt := parseQueueTS(startedAtStr.String)
			mature := startedAt.IsZero() || now.Sub(startedAt) > 30*24*time.Hour
			if mature {
				zeroStatsPaid90d := statsFresh && paid90d.Valid && finiteQueueValue(paid90d.Float64) && paid90d.Float64 == 0
				acceptedSince := parseQueueTS(acceptedSinceStr.String)
				fullWindow := !acceptedSince.IsZero() && !acceptedSince.After(now.AddDate(0, 0, -90))
				if zeroStatsPaid90d || (!positivePaid90d && fullWindow && acceptedFresh && paidAccepted90d == 0 && shownBounties90d == 0) {
					p.ZeroRecentPayout = true
				}
			}
		}

		// Personal history: merge my_reports + program_user_stats without double counting.
		hasUS := total.Valid && valid.Valid && total.Int64 > 0 && valid.Int64 >= 0 && valid.Int64 <= total.Int64
		my := myReports[p.ProgramID]
		if my.total > 0 && (!hasUS || my.total >= int(total.Int64)) {
			p.PersonalKnown = true
			p.SubmittedTotal = my.total
			p.ValidReports = my.valid
		} else if hasUS {
			p.PersonalKnown = true
			p.SubmittedTotal = int(total.Int64)
			p.ValidReports = int(valid.Int64)
		}

		// Personal platform standing from researcher_stats.
		if rs, ok := researcherStats[p.Platform]; ok {
			if rs.RemainingReports != nil && *rs.RemainingReports <= 0 {
				p.ReportQuotaExhausted = true
			}
			if p.ReqIDVerified && rs.Verified != nil {
				if *rs.Verified {
					p.IDVerifiedMet = true
				} else {
					p.IDVerifiedUnmet = true
				}
			}
			if p.ReqMinSignal > 0 && finiteQueueValue(p.ReqMinSignal) {
				if rs.SubjectToSignalReq != nil && !*rs.SubjectToSignalReq {
					p.SignalMet = true
				} else {
					var sig *float64
					if rs.PastYear.Signal != nil {
						sig = rs.PastYear.Signal
					} else if rs.AllTime.Signal != nil {
						sig = rs.AllTime.Signal
					}
					if sig != nil && finiteQueueValue(*sig) {
						if *sig >= p.ReqMinSignal {
							p.SignalMet = true
						} else {
							p.SignalUnmet = true
						}
					}
				}
			}
		}

		topTableUSD, tableKnown := rewardTableTopUSD(p.Rewards, p.Currency)
		hardReqUnmet := p.ReqCleared || p.ReqApplication || p.ReqEEA || p.IDVerifiedUnmet || p.SignalUnmet || p.ReportQuotaExhausted
		assess := testability.Assess(testability.ProgramInput{
			Platform:             p.Platform,
			OffersBounty:         p.OffersBounty,
			TopTableUSD:          topTableUSD,
			TableKnown:           tableKnown,
			PolicyText:           programPolicyText(policy.String, profileJSON.String),
			NoAutomationFlag:     p.NoAutomation,
			HeldCredAccounts:     cred.heldAccounts,
			OfferedCreds:         offeredCreds,
			PlatformEmailFlag:    testingKnown && platformEmail,
			HasSandboxOrAPIScope: surf.hasSandboxOrAPIScope,
			Fortress:             p.Fortress,
			HardReqUnmet:         hardReqUnmet,
		})
		p.AccountPolicyKnown = assess.PolicyKnown
		p.NoAutomation = p.NoAutomation || assess.PolicyNoAutomation
		p.AuthTestingBanned = assess.AuthTestingBanned
		p.AIAgentsBanned = assess.AIAgentsBanned
		p.TemporaryBountyPause = assess.TemporaryBountyPause
		p.CaptchaOrBotBlock = assess.CaptchaOrBotBlock
		p.SelfSignup = assess.SelfSignupMentioned
		p.PhoneOrOTPRequired = assess.PhoneOrOTPRequired
		p.ManualCouponOrRequest = assess.ManualCouponOrRequest
		p.PaidPlanRequired = assess.PaidPlanRequired
		p.SandboxOrAPIDocs = assess.SandboxOrAPIDocs
		p.HunterPrefersAuthAPI = hunterProfile.PrefersAuthAccessAPI

		out[p.ProgramID] = p
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, err
	}
	normalizeQueuePrograms(out)
	return out, wildcardRules, newRootTargets, nil
}

type queueMyReportAgg struct {
	total, valid int
}

func readQueueMyReports(ctx context.Context, reader queueReader) (map[int64]queueMyReportAgg, error) {
	rows, err := reader.QueryContext(ctx, `
		SELECT COALESCE(NULLIF(r.program_id, 0), p.id) AS pid,
			COUNT(*),
			SUM(CASE WHEN r.state IN ('accepted', 'resolved', 'accepted_risk') THEN 1 ELSE 0 END)
		FROM my_reports r
		LEFT JOIN programs p ON (r.program_id IS NULL OR r.program_id = 0)
			AND p.platform = r.platform
			AND r.program_handle <> ''
			AND lower(p.handle) = lower(r.program_handle)
			AND p.removed_at IS NULL
		WHERE r.gone_at IS NULL
			AND r.state NOT IN ('new', 'triaged', '')
			AND COALESCE(NULLIF(r.program_id, 0), p.id) IS NOT NULL
		GROUP BY pid`)
	if err != nil {
		return nil, fmt.Errorf("queue my_reports: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[int64]queueMyReportAgg{}
	for rows.Next() {
		var pid int64
		var agg queueMyReportAgg
		if err := rows.Scan(&pid, &agg.total, &agg.valid); err != nil {
			return nil, fmt.Errorf("queue my_reports scan: %w", err)
		}
		out[pid] = agg
	}
	return out, rows.Err()
}

func readQueueHunterProfile(ctx context.Context, reader queueReader) (testability.HunterProfile, error) {
	rows, err := reader.QueryContext(ctx, `
		SELECT title, vrt, submitted_vrt, original_vrt
		FROM my_reports
		WHERE gone_at IS NULL
			AND state IN ('accepted', 'resolved', 'accepted_risk')`)
	if err != nil {
		return testability.HunterProfile{}, fmt.Errorf("queue hunter profile: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var texts []string
	for rows.Next() {
		var title, vrt, subVRT, origVRT string
		if err := rows.Scan(&title, &vrt, &subVRT, &origVRT); err != nil {
			return testability.HunterProfile{}, fmt.Errorf("queue hunter profile scan: %w", err)
		}
		texts = append(texts, strings.Join([]string{title, vrt, subVRT, origVRT}, " "))
	}
	if err := rows.Err(); err != nil {
		return testability.HunterProfile{}, err
	}
	return testability.ClassifyHunterReports(texts), nil
}

func readQueueNewRootTargets(ctx context.Context, since time.Time, wildcardRules map[int64][]wildcardRule, reader queueReader) (map[queueTargetKey]bool, error) {
	rows, err := reader.QueryContext(ctx, `
		SELECT DISTINCT t.program_id, t.kind, t.value, t.apex, e.added_at
		FROM scope_entries e
		JOIN programs p ON p.id = e.program_id
		JOIN scope_targets t ON t.scope_entry_id = e.id
		WHERE e.in_scope = 1 AND e.removed_at IS NULL AND e.added_at >= ?1 AND e.added_bound = 0
			AND `+queueProgramLiveSQL+`
			AND t.kind IN `+webKinds+` AND t.apex <> ''
			AND NOT EXISTS (
				SELECT 1 FROM scope_targets t2 JOIN scope_entries e2 ON e2.id = t2.scope_entry_id
				WHERE t2.program_id = t.program_id AND t2.kind IN `+webKinds+` AND t2.apex <> '' AND t2.apex = t.apex
					AND e2.in_scope = 1 AND (e2.added_at IS NULL OR e2.added_at < e.added_at OR e2.added_bound = 1)
			)`, ts(since))
	if err != nil {
		return nil, fmt.Errorf("queue new root targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[queueTargetKey]bool{}
	for rows.Next() {
		var k queueTargetKey
		var apex, addedStr string
		if err := rows.Scan(&k.ProgramID, &k.Kind, &k.Value, &apex, &addedStr); err != nil {
			return nil, fmt.Errorf("queue new root targets scan: %w", err)
		}
		covered := isCoveredByWildcard(wildcardRules[k.ProgramID], k.Kind, k.Value, parseQueueTS(addedStr))
		if !qualifiesAsNewRoot(k.Kind, k.Value, apex, covered) {
			continue
		}
		out[k] = true
	}
	return out, rows.Err()
}

func readQueueResearcherStats(ctx context.Context, reader queueReader) (map[string]ResearcherStats, error) {
	rows, err := reader.QueryContext(ctx, `SELECT platform, username, captured_at, data FROM researcher_stats ORDER BY platform`)
	if err != nil {
		return nil, fmt.Errorf("queue researcher_stats: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]ResearcherStats{}
	for rows.Next() {
		var platformName, username, capturedAt, raw string
		if err := rows.Scan(&platformName, &username, &capturedAt, &raw); err != nil {
			return nil, fmt.Errorf("queue researcher_stats scan: %w", err)
		}
		item, err := decodeResearcherStatsRow(platformName, username, capturedAt, raw)
		if err != nil {
			return nil, err
		}
		out[platformName] = item
	}
	return out, rows.Err()
}

func parseQueueTS(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(TimeFormat, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func avgBountyMid(low, high sql.NullFloat64) (float64, bool) {
	hasLow := low.Valid && finiteQueueValue(low.Float64) && low.Float64 >= 0
	hasHigh := high.Valid && finiteQueueValue(high.Float64) && high.Float64 >= 0
	switch {
	case hasLow && hasHigh:
		return (low.Float64 + high.Float64) / 2, true
	case hasHigh:
		return high.Float64, true
	case hasLow:
		return low.Float64, true
	default:
		return 0, false
	}
}

func finiteQueueValue(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }

func queueQuality(raw string, score, freshWeighted, fresh sql.NullFloat64) (float64, bool) {
	var detail HuntDetail
	if json.Unmarshal([]byte(raw), &detail) == nil && len(detail.Parts) > 0 {
		sum, weight, known := 0.0, 0.0, 0.0
		var compKnown bool
		var compScore float64
		for _, part := range detail.Parts {
			if part.Key == "fresh" || !finiteQueueValue(part.Weight) || !finiteQueueValue(part.Score) || part.Weight <= 0 {
				continue
			}
			clamped := max(0, min(100, part.Score))
			sum += part.Weight * clamped
			weight += part.Weight
			if part.Known {
				known += part.Weight
			}
			if part.Key == "competition" {
				compKnown = part.Known
				compScore = clamped
			}
		}
		if weight > 0 {
			isKnown := known >= 0.5*weight
			q := sum / weight
			if known > 0 && known < 0.5*weight {
				alpha := known / (0.5 * weight)
				q = alpha*q + (1-alpha)*40.0
			}
			if compKnown && compScore < 35 {
				q *= 0.60 + 0.40*(compScore/35.0)
			}
			return q, isKnown
		}
	}
	if score.Valid && finiteQueueValue(score.Float64) {
		f := fresh.Float64
		if freshWeighted.Valid {
			f = freshWeighted.Float64
		}
		if !finiteQueueValue(f) {
			f = 0
		}
		value := max(0, min(100, score.Float64-f))
		return value, value == 0
	}
	return 45, false
}

const queueCohortPriorPeers = 4.0

// A platform is a cohort of programs, never a cohort of target rows. Ties take
// the middle rank; a single observation gives a neutral prior and small cohorts
// shrink toward 0.5 with prior weight queueCohortPriorPeers.
func normalizeQueuePrograms(programs map[int64]*queueProgram) {
	type observation struct {
		id    int64
		value float64
	}
	rankGroup := func(group []observation, assign func(id int64, rank float64, samples int)) {
		sort.Slice(group, func(i, j int) bool {
			if group[i].value != group[j].value {
				return group[i].value < group[j].value
			}
			return group[i].id < group[j].id
		})
		for start := 0; start < len(group); {
			end := start + 1
			for end < len(group) && group[end].value == group[start].value {
				end++
			}
			rank := 0.5
			if len(group) >= 2 {
				rawRank := 1 - float64(start+end)/(2*float64(len(group)))
				rank = (float64(len(group))*rawRank + queueCohortPriorPeers*0.5) / (float64(len(group)) + queueCohortPriorPeers)
			}
			for _, obs := range group[start:end] {
				assign(obs.id, rank, len(group))
			}
			start = end
		}
	}

	// Speed cohorts grouped by platform and speed basis.
	speedGroups := map[string][]observation{}
	for id, p := range programs {
		if p.SpeedKnown {
			key := p.Platform + "\x00" + p.SpeedBasis
			speedGroups[key] = append(speedGroups[key], observation{id, p.SpeedDays})
		}
	}
	for _, group := range speedGroups {
		rankGroup(group, func(id int64, rank float64, samples int) {
			p := programs[id]
			p.SpeedRank, p.SpeedRankKnown, p.SpeedSamples = rank, true, samples
		})
	}

	// Multi-signal duplicates cohorts grouped by (platform, signal).
	dupRanks := map[int64][]float64{}
	dupSamples := map[int64]int{}
	addDupSignal := func(extract func(p *queueProgram) (float64, bool)) {
		groups := map[string][]observation{}
		for id, p := range programs {
			if v, ok := extract(p); ok {
				groups[p.Platform] = append(groups[p.Platform], observation{id, v})
			}
		}
		for _, group := range groups {
			rankGroup(group, func(id int64, rank float64, samples int) {
				dupRanks[id] = append(dupRanks[id], rank)
				if samples > dupSamples[id] {
					dupSamples[id] = samples
				}
			})
		}
	}
	queueEffAssets := func(p *queueProgram) float64 {
		n := p.InScope
		if p.EffectiveInScope > 0 {
			n = p.EffectiveInScope
		}
		return math.Max(10, float64(n))
	}
	addDupSignal(func(p *queueProgram) (float64, bool) {
		if !p.DisclosuresKnown {
			return 0, false
		}
		return 100 * float64(p.Disclosed365) / queueEffAssets(p), true
	})
	addDupSignal(func(p *queueProgram) (float64, bool) {
		if !p.reportsKnown {
			return 0, false
		}
		return p.reports90dVal / queueEffAssets(p), true
	})
	addDupSignal(func(p *queueProgram) (float64, bool) {
		if !p.huntersKnown {
			return 0, false
		}
		return float64(p.HuntersCount) / queueEffAssets(p), true
	})
	addDupSignal(func(p *queueProgram) (float64, bool) {
		if !p.saturationKnown {
			return 0, false
		}
		return float64(p.KnownIssuesUnique) / queueEffAssets(p), true
	})

	for id, p := range programs {
		ranks := dupRanks[id]
		if len(ranks) == 0 {
			continue
		}
		p.DupKnown = true
		p.DupRankKnown = true
		p.DupSamples = dupSamples[id]
		if len(ranks) == 1 {
			p.DupRank = ranks[0]
			continue
		}
		minR, sumR := ranks[0], 0.0
		for _, r := range ranks {
			if r < minR {
				minR = r
			}
			sumR += r
		}
		p.DupRank = 0.70*minR + 0.30*(sumR/float64(len(ranks)))
	}
}
